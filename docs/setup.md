# Setup and operation

Use Ubuntu and Kali VMs with a shared VirtualBox host-only network; NAT may be used for package installation. Example addresses: Ubuntu 192.168.56.104, Kali 192.168.56.103. Confirm actual addresses and interface names before proceeding. Use an ordinary dedicated lab account without sudo and a unique lab password.

On Ubuntu install OpenSSH, UFW, Python venv and SQLite. Clone this repository, enter its directory, create a venv, install requirements and initialize the database as the ordinary account:

```sh
python3 -m venv venv
venv/bin/pip install -r requirements.txt
venv/bin/python database.py
```

Verify SSH and authentication logging at /var/log/auth.log. Set config.py to the actual lab interface and explicitly authorized test IP. Keep AUTO_BLOCK disabled until manual firewall behavior is verified. From the VM console, configure UFW to allow SSH from the isolated subnet and dashboard TCP 5000 from the legitimate host; verify rule ordering and activate UFW. Avoid disrupting existing firewall policy. Do not expose the dashboard publicly.

Run the detector and dashboard in separate terminals:

```sh
sudo ./venv/bin/python detector.py
./venv/bin/python app.py
```

Open http://192.168.56.104:5000 on the Windows host. Adjust the bind address in app.py if necessary. If SQLite access fails, stop both processes and inspect ownership of the database, WAL and SHM files; keep the dashboard unprivileged.

Use controlled manual authentication tests only on the authorized lab account. Verify a correct login, below-threshold failures, threshold detection, UFW rule ordering, denied new connections from the test source and continued legitimate access. Stop the detector before recovery to reset its in-memory counters:

```sh
sudo ./venv/bin/python unblock.py 192.168.56.103
```

Restart the detector and verify access. Blocks persist until recovery. Do not manually change managed rules without reconciling the database.
