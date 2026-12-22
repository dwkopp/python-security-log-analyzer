
# Python Security Log Analyzer

## Overview

A Python-based security automation tool designed to analyze authentication logs, identify potentially suspicious login activity, and generate security reports.

This project demonstrates foundational Security Operations Center (SOC) concepts, including log analysis, rule-based detection, input validation, security reporting, and automated software testing.

## Features

- Authentication log parsing
- Successful and failed login tracking
- Failed login aggregation by IP address
- Configurable security alert thresholds
- Potential brute-force activity detection
- IP address and log format validation
- Invalid entry handling
- Login failure rate calculation
- CSV security report generation
- Automated unit testing

## Technologies Used

- Python 3
- CSV
- Python unittest
- Python ipaddress module
- Python tempfile module
- Visual Studio Code

## Project Structure

- log_analyzer.py: Main security analysis application
- test_log_analyzer.py: Automated unit tests
- logs.txt: Simulated authentication logs
- security_report.csv: Generated security report

## Usage

1. Clone or download this repository.
2. Ensure Python 3 is installed.
3. Open a terminal in the project directory.
4. Run the following command:

    python log_analyzer.py

5. Enter a failed login alert threshold.
6. Review the security alerts and generated CSV report.

No third-party Python packages are required.

## Detection Logic

The analyzer aggregates failed authentication attempts by source IP address.

When an IP address reaches or exceeds the configured threshold, the application generates a security alert.

This demonstrates basic threshold-based detection used in security monitoring environments.

## Testing

The application includes seven automated unit tests covering:

- Successful login processing
- Failed login aggregation
- Invalid log entries
- Empty log files
- Above-threshold detection
- Exact-threshold detection
- Below-threshold detection

Run the automated test suite with:

    python test_log_analyzer.py -v

## Limitations

This project uses simulated authentication logs and cumulative failed login counts. Alerts indicate potentially suspicious activity rather than confirmed malicious behavior.

## Future Improvements

- Timestamp-based detection
- Username and account tracking
- Password spraying detection
- Configurable detection time windows
- Alert severity classification
- Integration with a SIEM platform
- Real-time log monitoring

## Author

Dustin Kopp

Computer Science Student | University of Illinois Springfield

Cybersecurity and Security Operations
