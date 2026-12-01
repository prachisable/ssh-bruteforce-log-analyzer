# SSH Brute-Force Log Analyzer using Python

## About the Project

I created this project to practise basic SOC Analyst skills using Python. The main purpose is to analyse Linux SSH authentication logs and identify suspicious login activities.

The tool checks for repeated failed login attempts from the same IP address and highlights cases where a successful login happens after those failures. This could indicate a possible brute-force attack or unauthorised access.

## What Does This Project Do?

The tool follows two basic detection rules:

1. **Brute-force detection:** It checks whether an IP address has made 10 or more failed SSH login attempts within 5 minutes.
2. **Possible successful compromise:** It checks whether the same IP address successfully logged in after the failed attempts.

The detection threshold and time window can also be changed while running the script.

This project is related to MITRE ATT&CK technique **T1110 – Brute Force**.

## Tools and Technologies Used

- Python 3
- Visual Studio Code
- Linux SSH authentication log format (`auth.log`)
- Python standard library

No additional Python packages are required.

## Project Files

- `log_analyzer.py` – Main Python script that analyses the authentication logs.
- `generate_sample_log.py` – Creates sample log data for testing.
- `sample_auth.log` – Contains synthetic SSH login activities.
- `README.md` – Project documentation.
- `screenshots/` – Folder to store screenshots of the execution and results.

## How to Run the Project

Follow these steps to run the project on your computer.

**Step 1: Open the project folder**

Open the extracted project folder in Visual Studio Code.

**Step 2: Open the terminal**

In VS Code, go to Terminal → New Terminal.

**Step 3: Generate sample log data**

Run the following command:

```bash
python generate_sample_log.py
```

This creates a sample `sample_auth.log` file containing successful and failed SSH login activities.

**Step 4: Run the log analyzer**

Execute the following command:

```bash
python log_analyzer.py sample_auth.log --year 2026 --csv report.csv
```

The script analyses the log file and displays any suspicious activity found.

**Step 5: Check the report**

After execution, check the terminal for alerts and open `report.csv` to view the findings in a structured format.

You can also change the detection settings using these options:

- `--threshold` – Number of failed login attempts required to trigger an alert.
- `--window` – Time period in minutes used for detection.
- `--csv` – File name used to save the analysis report.

## Sample Detection Output

For example, the tool may generate an alert like this:

```text
[ALERT] 203.0.113.45: 18 failures (18 in window)
users: admin, oracle, root, test, ubuntu
success after failures: YES - INVESTIGATE
```

This indicates that the IP address made repeated failed login attempts and later had a successful login.

## Findings from the Sample Logs

While analysing the sample data, the following activities are included:

- `203.0.113.45` made 18 failed login attempts within a short period and later successfully logged in as root. This is treated as suspicious activity that needs investigation.
- `203.0.113.99` made only 3 failed attempts and did not reach the configured detection threshold.

These examples helped me understand how detection thresholds work and why suspicious login activity needs to be investigated.

## Recommended Actions for a SOC Analyst

If this type of activity is detected on a real server, an analyst should investigate before taking action.

Some possible response steps include:

- Investigate the source IP address and related login activity.
- Review the affected user account.
- Check for unauthorised users, SSH keys or scheduled tasks.
- Reset credentials if compromise is confirmed.
- Consider blocking the source IP based on the investigation.
- Review SSH configuration and consider disabling password-based login in favour of key-based authentication.

## What I Learned

Through this project, I practised:

- Reading and understanding Linux SSH authentication logs.
- Using Python to identify failed and successful login attempts.
- Detecting repeated login failures using a threshold and time window.
- Generating a CSV report to document suspicious activity.
- Understanding how a SOC analyst can investigate possible brute-force attacks.

## Limitations and Future Improvements

Currently, the project focuses on SSH authentication log analysis using sample data.

Some improvements I would like to work on in the future are:

- Adding JSON report generation.
- Testing the tool with logs from a Linux home lab.
- Exploring integration with SIEM tools such as Splunk or Wazuh.
- Adding threat intelligence information to support investigations.

## Note

This project uses synthetic sample logs for learning and testing purposes. The IP addresses used in the sample data belong to documentation ranges and do not represent real attackers.
