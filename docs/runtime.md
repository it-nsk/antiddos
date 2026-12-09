# Данные и пути установленной службы

The daemon runs as the `logban` system user. Its main paths are:

| Item | Path |
| --- | --- |
| Config | `/etc/logban/config.json` |
| Binary | `/usr/local/bin/logban` |
| SQLite database | `/var/lib/logban/logban.sqlite` |
| systemd unit | `logban.service` |
| Web users and sessions | `/var/lib/logban-web/users.sqlite` |
| Optional web unit | `logban-web.service` |

SQLite contains `traffic_samples`, `detections`, and `active_blocks`. Traffic is aggregated into 15-second buckets and flushed every 15 seconds. Detection rows are written when thresholds are reached. For firewall modes, the managed LogBan set/ipset is reconciled with SQLite at startup and in the background once a minute; firewall state is authoritative. The admin UI button or `sudo logban blocks reconcile` also restores detected SQLite-only bans into the managed firewall. Saving a whitelist in the UI immediately removes matching active bans from both places; manual configuration changes require a daemon restart. For UI edits, follow the application status shown by the panel.


[Содержание руководства](README.md)
