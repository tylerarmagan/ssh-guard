# Security policy

SSH Guard is an educational defensive prototype for explicitly authorized, isolated lab networks only.

Keep the dashboard off public networks; it has no authentication. Never publish credentials, raw authentication logs, runtime databases, or private keys. Review screenshots for sensitive information before upload. Run Flask without root privileges; the detector and recovery utility require privileged access to logs and UFW. Automatic containment is explicitly restricted to the configured lab source.

Report vulnerabilities privately to the repository owner using GitHub private vulnerability reporting if enabled. Do not include real credentials or personal data.
