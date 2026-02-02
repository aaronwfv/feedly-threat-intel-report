# Feedly Threat Intelligence Report Generator

Generates a CSV trend report of threat intelligence entities (threat actors, malware, CVEs, TTPs) from Feedly team boards.

## What It Does

This script fetches articles from your Feedly team board and extracts threat intelligence entities, producing a CSV report showing:

- **Threat Actors** - APT groups, cybercriminal organizations
- **Malware Families** - Ransomware, trojans, and other malware
- **CVEs** - Common Vulnerabilities and Exposures
- **TTPs** - MITRE ATT&CK techniques and tactics

For each entity, the report includes mention counts, date ranges, salience scores, and sample articles.

## Requirements

- Python 3.7+
- `requests` library
- Feedly API key with access to the team board

## Installation

1. Create and activate a virtual environment:
   ```bash
   python -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```

2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

3. Configure your API key:
   ```bash
   cp .env.example .env
   # Edit .env and add your Feedly API key
   ```

## Configuration

Set your Feedly API key and enterprise name in one of two ways:

1. **Environment variables:**
   ```bash
   export FEEDLY_API_KEY=your_api_key_here
   export FEEDLY_ENTERPRISE=your_enterprise_name
   ```

2. **`.env` file** (in the same directory as the script):
   ```
   FEEDLY_API_KEY=your_api_key_here
   FEEDLY_ENTERPRISE=your_enterprise_name
   ```

The enterprise name is used to construct the stream ID: `enterprise/{enterprise}/tag/global.annotated`

## Usage

### Basic Usage (30-day rolling window)

```bash
# With enterprise set in .env or environment
python threat_intel_report.py -o report.csv

# Or specify enterprise on command line
python threat_intel_report.py --enterprise your_enterprise_name -o report.csv
```

### Custom Date Range

```bash
# Last 60 days
python threat_intel_report.py --days 60 -o report.csv

# Last 7 days
python threat_intel_report.py --days 7 -o weekly_report.csv
```

### Filter by Minimum Mentions

```bash
# Only include entities mentioned in 5+ articles
python threat_intel_report.py --min-mentions 5 -o report.csv
```

### Verbose Mode

```bash
python threat_intel_report.py -v -o report.csv
```

### Custom Stream ID (Advanced)

```bash
# Override the full stream ID (ignores --enterprise)
python threat_intel_report.py --stream-id "enterprise/yourorg/tag/custom.board" -o report.csv
```

### All Options

```bash
python threat_intel_report.py --help
```

```
usage: threat_intel_report.py [-h] [-o OUTPUT] [--days DAYS] [--enterprise ENTERPRISE]
                              [--stream-id STREAM_ID] [--min-mentions MIN_MENTIONS] [-v]

Generate threat intelligence trend report from Feedly boards

optional arguments:
  -h, --help            show this help message and exit
  -o OUTPUT, --output OUTPUT
                        Output CSV file path (default: threat_intel_report.csv)
  --days DAYS           Number of days to look back (default: 30)
  --enterprise ENTERPRISE
                        Feedly enterprise name (or set FEEDLY_ENTERPRISE env var)
  --stream-id STREAM_ID
                        Override full stream ID (ignores --enterprise if provided)
  --min-mentions MIN_MENTIONS
                        Minimum mention count to include in report (default: 1)
  -v, --verbose         Print progress information
```

## Output Format

The script generates a CSV file with the following columns:

| Column | Description |
|--------|-------------|
| `entity_type` | Type of entity: `threatActor`, `malwareFamily`, `cve`, `mitreAttack` |
| `entity_id` | Feedly's unique identifier for the entity |
| `entity_name` | Human-readable name (e.g., "APT29", "LockBit", "CVE-2024-1234") |
| `mention_count` | Number of articles mentioning this entity |
| `first_seen` | Earliest article date in the report period (YYYY-MM-DD HH:MM) |
| `last_seen` | Most recent article date (YYYY-MM-DD HH:MM) |
| `salience_about_count` | Number of articles where this entity is the main topic |
| `sample_articles` | Pipe-delimited titles of up to 3 recent articles |
| `sample_urls` | Pipe-delimited URLs of up to 3 recent articles |

### Example Output

```csv
entity_type,entity_id,entity_name,mention_count,first_seen,last_seen,salience_about_count,sample_articles,sample_urls
threatActor,nlp/f/entity/gz:ta:abc123,APT29,45,2025-01-03 08:15,2025-01-31 14:30,32,Article 1|Article 2|Article 3,https://...|https://...|https://...
malwareFamily,nlp/f/entity/gz:mal:xyz789,LockBit,38,2025-01-05 10:22,2025-01-30 09:45,28,...,...
```

## Scheduling

To run this report on a schedule, you can use cron (Linux/Mac) or Task Scheduler (Windows).

### Example Cron Entry (Weekly Monday 8am)

```bash
0 8 * * 1 cd /path/to/script && ./venv/bin/python threat_intel_report.py -o weekly_report_$(date +\%Y\%m\%d).csv
```

## Troubleshooting

### "FEEDLY_API_KEY not found"

Ensure your API key is set either as an environment variable or in a `.env` file in the same directory as the script.

### "Invalid API key" (401 error)

Your API key may be expired or incorrect. Generate a new one from your Feedly account settings.

### "Access forbidden" (403 error)

Your API key may not have permission to access the specified stream. Contact your Feedly administrator.

### Rate limiting (429 error)

The script automatically handles rate limiting with exponential backoff. If you see frequent rate limit messages, try running during off-peak hours or reduce the date range.

## Support

For questions about this script, contact your Feedly customer success representative.
