# MiMo Compliance Checker

Regulatory compliance checking tool for cryptocurrency transactions. Checks addresses against OFAC sanctions list patterns and flags suspicious activity based on configurable rules.

## Features

- **OFAC Sanctions Screening**: Pattern-based and list-based address checking against sanctions lists
- **AML Transaction Analysis**: Velocity analysis, structuring detection, round-number flagging
- **Configurable Rule Engine**: Extensible compliance rules with categories (AML, CTF, Fraud, KYC, Jurisdiction)
- **Risk Scoring**: Multi-factor risk scoring with severity levels (LOW, MEDIUM, HIGH, CRITICAL)
- **Detailed Reports**: Full compliance reports with actionable recommendations

## Installation

```bash
pip install -r requirements.txt
```

## Usage

```bash
python checker.py
```

## Project Structure

- `checker.py` - Main compliance checking orchestrator
- `rules.py` - Configurable compliance rules engine
- `models.py` - Data models for transactions and compliance results
- `requirements.txt` - Python dependencies
- `README.md` - This file

## Built With

This project was developed with assistance from **MiMo V2.5**, an advanced AI model by Xiaomi.

## License

MIT License
