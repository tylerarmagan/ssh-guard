# SSH Guard

A defensive SSH brute-force detection and automated response system developed for a CY-367 Network Security course.

SSH Guard monitors Linux authentication logs, detects repeated failed password attempts within a rolling window, applies targeted UFW rules, and displays security events in a live Flask dashboard.

## Architecture

```mermaid
flowchart TD
    K[Kali authorized test VM] --> S[Ubuntu OpenSSH]
    W[Windows legitimate client] --> S
    S --> L[Authentication log]
    L --> D[Python detector]
    D --> F[UFW SSH containment]
    D --> DB[(SQLite)]
    F --> DB
    DB --> A[Flask REST API]
    A --> UI[Local web dashboard]
```

## Lab results

| Metric | Observed result |
|---|---|
| Detection threshold | 5 failures from one IP in 60 seconds |
| Initial time to threshold | 59 seconds |
| Automated response operation | 409 ms, one measured trial |
| Legitimate access during containment | Passed |
| Recovery | Passed |
| Dashboard refresh | Every 3 seconds |
| False positives | None observed in controlled tests |

The response measurement includes the blocking operation and associated database writes; it is not total attack-to-containment latency.

## Environment

Ubuntu protected server: 192.168.56.104; Kali authorized test source: 192.168.56.103; Windows host: legitimate client and dashboard browser. All testing uses an isolated VirtualBox host-only network.

## Documentation

See [setup and operation](docs/setup.md), [evaluation](docs/evaluation.md), and [security policy](SECURITY.md).

## Screenshots

See [implementation evidence](screenshots/README.md).

## Limitations

Educational prototype, not production-ready. Automatic blocking is restricted to the authorized lab source; dashboard is read-only; health is heartbeat-based; recovery is manual; database block state is not independently reconciled with firewall rules. No production-scale false-positive claims are made.

