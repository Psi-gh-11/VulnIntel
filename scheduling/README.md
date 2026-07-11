# Scheduling the Builder (runs every 24 hours)

The Builder (`builder/build_package.py`) performs exactly **one build** each
time it's executed — it does not schedule itself. Use your OS's native
scheduler to run it every 24 hours. This keeps the builder simple, testable,
and independent of any particular scheduling library.

---

## Linux / macOS — cron

1. Open your crontab:
   ```bash
   crontab -e
   ```
2. Add a line to run the builder once a day at, e.g., 02:00:
   ```cron
   0 2 * * * cd /path/to/VulnIntel/builder && /path/to/venv/bin/python build_package.py --config ../config/builder_config.json --sign-key keys/private_key.pem >> ../logs/builder_cron.log 2>&1
   ```
3. Save and confirm it's registered:
   ```bash
   crontab -l
   ```

---

## Windows — Task Scheduler

**Option A — GUI**
1. Open **Task Scheduler** → *Create Task*.
2. **General tab**: Name it `VulnIntel Threat Intel Builder`. Run whether user is logged in or not.
3. **Triggers tab** → *New* → Daily, set start time (e.g. 2:00 AM), recur every 1 day.
4. **Actions tab** → *New* → Action: *Start a program*.
   - Program/script: `C:\path\to\venv\Scripts\python.exe`
   - Add arguments: `build_package.py --config ..\config\builder_config.json --sign-key keys\private_key.pem`
   - Start in: `C:\path\to\VulnIntel\builder`
5. **Conditions/Settings**: enable "Start the task only if the computer is on AC power" as desired; enable "Run task as soon as possible after a scheduled start is missed."
6. Save.

**Option B — PowerShell (equivalent, scriptable)**
```powershell
$action = New-ScheduledTaskAction -Execute "C:\path\to\venv\Scripts\python.exe" `
    -Argument "build_package.py --config ..\config\builder_config.json --sign-key keys\private_key.pem" `
    -WorkingDirectory "C:\path\to\VulnIntel\builder"
$trigger = New-ScheduledTaskTrigger -Daily -At 2:00AM
Register-ScheduledTask -TaskName "VulnIntel Threat Intel Builder" -Action $action -Trigger $trigger
```

---

## Notes

- The Builder machine must have internet access; the offline VulnIntel
  instance must not. Never schedule the Builder to run on the air-gapped
  machine itself.
- Logs are written to `logs/builder.log` (structured) regardless of which
  scheduler triggers the run; redirect stdout separately if you want a
  scheduler-specific log too (see the cron example above).
- If a scheduled run fails (e.g. no internet, upload provider down), the
  Builder keeps whatever local ZIP it managed to build and logs the failure
  — it never deletes a previously-successful package.
