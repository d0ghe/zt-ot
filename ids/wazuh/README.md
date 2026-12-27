# Wazuh

Wazuh collects what the sensor and the correlator produce, ranks it and keeps it. It detects
nothing by itself here, so the lab works without it.

| Source | File in the manager | What it says |
|---|---|---|
| Suricata | `/var/log/suricata/eve.json` | Something on the wire: a PLC reached without the PEP, a scan, a write. Not whether it was allowed. |
| Correlator | `/var/log/zt-ot/incidents.ndjson` | The same alerts read against the PDP's log. These are the ones to be woken up for. |

| Rule | Level | Means |
|---|---|---|
| 100200 | 12 | A PLC was reached without the PEP |
| 100201 | 8 | Somebody scans a station |
| 100202 | 5 | A command, a write, a stop or a program change, by anyone. An approved one is one of these too. |
| 100210 | 10 | Incident from the correlator |
| 100211 | 14 | Incident of high severity |

## Running it

Only the manager, which takes about 300 MB. The indexer and the dashboard, Wazuh's web pages,
want 8 GB and are left out, so alerts are read from a file.

```
# 1. the lab with the sensor; this also creates the volume with Suricata's log
docker compose --profile ids up -d

# 2. the correlator, which creates the file that Wazuh is going to watch
docker compose --profile ids run --rm -v ./ids/wazuh/feed:/feed correlator \
  python -m ids.correlate --eve /var/log/suricata/eve.json --db /data/ztot.db --ndjson /feed/incidents.ndjson

# 3. the manager
docker compose -f ids/wazuh/docker-compose.wazuh.yml up -d

# 4. something to see
docker compose --profile attack run --rm attacker

# 5. step 2 again, by cron for example: it adds only what is new

# 6. the result
docker exec zt-ot-wazuh tail -f /var/ossec/logs/alerts/alerts.json
```

Do not leave out step 2. If the file is not there when the manager starts, Wazuh takes what the
first run writes for old and never reports it.

On a Linux host the correlator needs to be able to write to the folder first:
`sudo chown 10001 ids/wazuh/feed`.

Wazuh reads only what is added after it started. It logs one error at the start, `Missing
enabled field`, from the vulnerability scanner, which is not used here.

## Files

- `ossec.conf`: the manager's configuration, cut down to reading the two files.
- `local_rules.xml`: the rules above.
- `docker-compose.wazuh.yml`: the manager.
- `feed/`: where the correlator writes.
