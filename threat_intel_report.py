#!/usr/bin/env python3
"""
Feedly Threat Intelligence Report Generator

Fetches articles from Feedly team boards and generates a CSV trend report
of threat intelligence entities (threat actors, malware, CVEs, TTPs) from
the past N days.

© 2025 Feedly, Inc. All rights reserved.

DISCLAIMERS. THE API SCRIPTS ARE PROVIDED "AS IS" FOR YOUR INTERNAL BUSINESS
USE ONLY. THE ENTIRE RISK AS TO THE QUALITY AND PERFORMANCE OF THE API SCRIPTS
IS WITH YOU. YOU AGREE THAT YOUR USE OF THE API SCRIPTS WILL BE AT YOUR SOLE
RISK. TO THE FULLEST EXTENT PERMITTED BY LAW, FEEDLY DISCLAIMS ALL WARRANTIES,
EXPRESS OR IMPLIED, IN CONNECTION WITH THE API SCRIPTS AND YOUR USE THEREOF,
INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE, AND NON-INFRINGEMENT. FEEDLY MAKES NO
WARRANTIES OR REPRESENTATIONS ABOUT THE ACCURACY OR COMPLETENESS OF THE API
SCRIPTS AND NO REPRESENTATIONS THAT THE API SCRIPTS ARE NOT OTHERWISE
ENCUMBERED BY ANY THIRD PARTY LICENSE, INCLUDING ANY OPEN-SOURCE LICENSE.
FEEDLY ASSUMES NO LIABILITY OR RESPONSIBILITY FOR ANY: (1) ERRORS, MISTAKES,
OR INACCURACIES; (2) PERSONAL INJURY OR PROPERTY DAMAGE, OF ANY NATURE
WHATSOEVER, RESULTING FROM YOUR USE OF THE API SCRIPTS; (3) ANY UNAUTHORIZED
ACCESS TO OR USE OF API SCRIPTS; (4) ANY INTERRUPTION OR CESSATION OF
TRANSMISSION TO OR FROM THE API SCRIPTS; (5) ANY BUGS, VIRUSES, TROJAN HORSES,
OR THE LIKE WHICH MAY BE TRANSMITTED TO OR THROUGH THE API SCRIPTS BY ANY
THIRD PARTY; OR (6) ANY ERRORS OR OMISSIONS IN THE API SCRIPTS OR FOR ANY LOSS
OR DAMAGE OF ANY KIND INCURRED AS A RESULT OF THE USE OF THE API SCRIPTS.

LIMITATION OF LIABILITY. IN NO EVENT SHALL FEEDLY BE LIABLE FOR ANY DAMAGES.
FURTHER, IN NO EVENT SHALL FEEDLY BE LIABLE FOR ANY CONSEQUENTIAL, INCIDENTAL
OR INDIRECT DAMAGES, INCLUDING, WITHOUT LIMITATION, ANY LOSS OF DATA, OR LOSS
OF PROFITS OR LOST SAVINGS, ARISING OUT OF USE OF OR INABILITY TO USE THE
LICENSED PRODUCT, EVEN IF FEEDLY HAS BEEN ADVISED OF THE POSSIBILITY OF SUCH
DAMAGES, OR FOR ANY CLAIM BY ANY THIRD PARTY.

YOU ACKNOWLEDGE THAT YOU HAVE READ AND UNDERSTAND THESE TERMS AND AGREE TO BE
BOUND BY THEM. YOU FURTHER AGREE THAT THESE TERMS ARE THE COMPLETE AND
EXCLUSIVE STATEMENT OF THE AGREEMENT BETWEEN YOU AND FEEDLY FOR THE USE OF THE
API SCRIPTS, AND THESE TERMS SUPERSEDE ANY PRIOR AGREEMENT, ORAL OR WRITTEN,
AND ANY OTHER COMMUNICATIONS RELATING TO THE SUBJECT MATTER HEREOF.
"""

import argparse
import csv
import os
import sys
import time
from collections import defaultdict
from datetime import datetime

import requests

# Stream ID template
STREAM_ID_TEMPLATE = "enterprise/{enterprise}/tag/global.annotated"

# Entity types to extract
ENTITY_TYPES = {"threatActor", "malwareFamily", "mitreAttack"}

# Base URL for Feedly API
FEEDLY_API_BASE = "https://api.feedly.com"


def load_env_file():
    """Load environment variables from .env file if present."""
    env_path = os.path.join(os.path.dirname(__file__), ".env")
    if os.path.exists(env_path):
        with open(env_path) as f:
            for line in f:
                line = line.strip()
                if line and "=" in line and not line.startswith("#"):
                    key, value = line.split("=", 1)
                    key = key.strip()
                    value = value.strip()
                    if key and key not in os.environ:
                        os.environ[key] = value


def get_config():
    """Load configuration from environment or .env file."""
    load_env_file()

    api_key = os.environ.get("FEEDLY_API_KEY")
    enterprise = os.environ.get("FEEDLY_ENTERPRISE")

    return {"api_key": api_key, "enterprise": enterprise}


def api_request(url, headers, params=None, max_retries=5, verbose=False):
    """Make API request with exponential backoff retry logic."""
    for attempt in range(max_retries):
        try:
            response = requests.get(url, headers=headers, params=params, timeout=30)

            if response.status_code == 200:
                return response.json()

            if response.status_code == 429:
                # Rate limited - check Retry-After header
                retry_after = response.headers.get("Retry-After")
                if retry_after:
                    wait_time = int(retry_after)
                else:
                    wait_time = 2 ** attempt

                if verbose:
                    print(f"  Rate limited. Waiting {wait_time}s before retry...")
                time.sleep(wait_time)
                continue

            if response.status_code == 401:
                print("Error: Invalid API key. Check your FEEDLY_API_KEY.", file=sys.stderr)
                sys.exit(1)

            if response.status_code == 403:
                print("Error: Access forbidden. Check API key permissions.", file=sys.stderr)
                sys.exit(1)

            # Other errors
            print(f"Error: API returned status {response.status_code}", file=sys.stderr)
            if verbose:
                print(f"  Response: {response.text[:500]}", file=sys.stderr)

            if attempt < max_retries - 1:
                wait_time = 2 ** attempt
                time.sleep(wait_time)
                continue

        except requests.exceptions.RequestException as e:
            if verbose:
                print(f"  Request error: {e}", file=sys.stderr)
            if attempt < max_retries - 1:
                wait_time = 2 ** attempt
                time.sleep(wait_time)
                continue
            raise

    raise Exception(f"Max retries ({max_retries}) exceeded for API request")


def fetch_articles(api_key, stream_id, days, verbose=False):
    """Fetch all articles from the stream within the date range."""
    headers = {"Authorization": f"Bearer {api_key}"}

    # Calculate newerThan as negative milliseconds for rolling window
    newer_than = -1 * days * 24 * 60 * 60 * 1000

    url = f"{FEEDLY_API_BASE}/v3/streams/contents"
    params = {
        "streamId": stream_id,
        "newerThan": newer_than,
        "count": 100,
    }

    all_articles = []
    continuation = None
    page = 1

    while True:
        if continuation:
            params["continuation"] = continuation

        if verbose:
            print(f"  Fetching page {page}...")

        data = api_request(url, headers, params, verbose=verbose)

        items = data.get("items", [])
        all_articles.extend(items)

        if verbose:
            print(f"    Retrieved {len(items)} articles (total: {len(all_articles)})")

        continuation = data.get("continuation")
        if not continuation:
            break

        page += 1
        # Small delay between pages to be respectful
        time.sleep(0.5)

    return all_articles


def extract_entities(articles, verbose=False):
    """Extract and aggregate entities from articles."""
    # Structure: entity_id -> {info about entity}
    entities = defaultdict(lambda: {
        "entity_type": None,
        "entity_id": None,
        "entity_name": None,
        "articles": [],  # List of (title, url, published_date)
        "salience_about_count": 0,
    })

    for article in articles:
        article_title = article.get("title", "Untitled")
        article_url = article.get("canonicalUrl") or article.get("originId", "")
        published = article.get("published", 0)
        published_date = datetime.fromtimestamp(published / 1000) if published else None

        article_entities = article.get("entities", [])

        for entity in article_entities:
            entity_id = entity.get("id", "")
            entity_type = entity.get("type", "")
            entity_label = entity.get("label", "")
            salience = entity.get("salienceLevel", "")

            # Determine entity type
            if entity_type in ENTITY_TYPES:
                normalized_type = entity_type
            elif "vulnerability/m/entity/CVE" in entity_id:
                normalized_type = "cve"
            else:
                continue

            # Store entity info
            ent = entities[entity_id]
            ent["entity_type"] = normalized_type
            ent["entity_id"] = entity_id
            ent["entity_name"] = entity_label
            ent["articles"].append((article_title, article_url, published_date))

            if salience == "about":
                ent["salience_about_count"] += 1

    if verbose:
        print(f"  Extracted {len(entities)} unique entities")

    return entities


def generate_report(entities, min_mentions=1, verbose=False):
    """Generate report data from extracted entities."""
    report_rows = []

    for entity_id, data in entities.items():
        mention_count = len(data["articles"])

        if mention_count < min_mentions:
            continue

        # Sort articles by date
        articles_sorted = sorted(
            data["articles"],
            key=lambda x: x[2] if x[2] else datetime.min
        )

        # Get date range
        first_seen = articles_sorted[0][2]
        last_seen = articles_sorted[-1][2]

        # Format dates
        first_seen_str = first_seen.strftime("%Y-%m-%d %H:%M") if first_seen else ""
        last_seen_str = last_seen.strftime("%Y-%m-%d %H:%M") if last_seen else ""

        # Get sample articles (up to 3, most recent)
        recent_articles = articles_sorted[-3:]
        sample_titles = [a[0] for a in recent_articles]
        sample_urls = [a[1] for a in recent_articles]

        report_rows.append({
            "entity_type": data["entity_type"],
            "entity_id": data["entity_id"],
            "entity_name": data["entity_name"],
            "mention_count": mention_count,
            "first_seen": first_seen_str,
            "last_seen": last_seen_str,
            "salience_about_count": data["salience_about_count"],
            "sample_articles": "|".join(sample_titles),
            "sample_urls": "|".join(sample_urls),
        })

    # Sort by mention count descending
    report_rows.sort(key=lambda x: x["mention_count"], reverse=True)

    if verbose:
        print(f"  Generated {len(report_rows)} report rows (min mentions: {min_mentions})")

    return report_rows


def write_csv(rows, output_path, verbose=False):
    """Write report rows to CSV file."""
    fieldnames = [
        "entity_type",
        "entity_id",
        "entity_name",
        "mention_count",
        "first_seen",
        "last_seen",
        "salience_about_count",
        "sample_articles",
        "sample_urls",
    ]

    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    if verbose:
        print(f"  Wrote {len(rows)} rows to {output_path}")


def main():
    parser = argparse.ArgumentParser(
        description="Generate threat intelligence trend report from Feedly boards"
    )
    parser.add_argument(
        "-o", "--output",
        default="threat_intel_report.csv",
        help="Output CSV file path (default: threat_intel_report.csv)"
    )
    parser.add_argument(
        "--days",
        type=int,
        default=30,
        help="Number of days to look back (default: 30)"
    )
    parser.add_argument(
        "--enterprise",
        help="Feedly enterprise name (or set FEEDLY_ENTERPRISE env var)"
    )
    parser.add_argument(
        "--stream-id",
        help="Override full stream ID (ignores --enterprise if provided)"
    )
    parser.add_argument(
        "--min-mentions",
        type=int,
        default=1,
        help="Minimum mention count to include in report (default: 1)"
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Print progress information"
    )

    args = parser.parse_args()

    # Load configuration
    config = get_config()
    api_key = config["api_key"]

    if not api_key:
        print("Error: FEEDLY_API_KEY not found.", file=sys.stderr)
        print("Set it as an environment variable or in a .env file.", file=sys.stderr)
        sys.exit(1)

    # Determine stream ID
    if args.stream_id:
        stream_id = args.stream_id
    else:
        enterprise = args.enterprise or config["enterprise"]
        if not enterprise:
            print("Error: Enterprise name required.", file=sys.stderr)
            print("Set via --enterprise flag or FEEDLY_ENTERPRISE env var.", file=sys.stderr)
            sys.exit(1)
        stream_id = STREAM_ID_TEMPLATE.format(enterprise=enterprise)

    if args.verbose:
        print(f"Threat Intelligence Report Generator")
        print(f"  Stream: {stream_id}")
        print(f"  Date range: last {args.days} days")
        print(f"  Output: {args.output}")
        print()

    # Fetch articles
    if args.verbose:
        print("Fetching articles...")

    articles = fetch_articles(
        api_key,
        stream_id,
        args.days,
        verbose=args.verbose
    )

    if not articles:
        print("No articles found in the specified date range.", file=sys.stderr)
        sys.exit(0)

    if args.verbose:
        print(f"\nTotal articles fetched: {len(articles)}")
        print()

    # Extract entities
    if args.verbose:
        print("Extracting entities...")

    entities = extract_entities(articles, verbose=args.verbose)

    if not entities:
        print("No threat intelligence entities found.", file=sys.stderr)
        sys.exit(0)

    # Generate report
    if args.verbose:
        print("\nGenerating report...")

    report_rows = generate_report(
        entities,
        min_mentions=args.min_mentions,
        verbose=args.verbose
    )

    if not report_rows:
        print("No entities met the minimum mention threshold.", file=sys.stderr)
        sys.exit(0)

    # Write CSV
    if args.verbose:
        print("\nWriting CSV...")

    write_csv(report_rows, args.output, verbose=args.verbose)

    # Summary
    if args.verbose:
        print("\nReport Summary:")
        type_counts = defaultdict(int)
        for row in report_rows:
            type_counts[row["entity_type"]] += 1
        for entity_type, count in sorted(type_counts.items()):
            print(f"  {entity_type}: {count} entities")
        print(f"\nReport saved to: {args.output}")
    else:
        print(f"Report saved to: {args.output}")


if __name__ == "__main__":
    main()
