# HVMC updater repair (SuperWall Kids 0.5.24)

On successful authenticated sync against `https://superwall.hvmc.nl`, the installed
SuperWall service can launch its own fixed repair mode in the enrolled target
user's active console session. It queries the real non-administrator user token;
it does not duplicate or use the SYSTEM token for the repair. No remote shell,
arbitrary command, target path, or download URL is accepted from a server.

The repair only operates on an existing standard HVMC per-user installation
(`%LOCALAPPDATA%\Bendemen\HVMC\App\HVMC.exe`). It downloads the known v3.108
update agent only if the approved HVMC version is at least 3.108, downgrades
are disabled, and the existing agent cannot be used. The binary version,
length and pinned SHA-256 are checked. Newer launchers/agents are preserved;
a running agent, Minecraft and the launcher are not killed. The agent's
normal Windows logon entry is restored. The ordinary HVMC updater then polls
the account pool to install the approved release after the launcher closes.

Repairs retry after a normal authorized policy sync when the target user logs
in; the running agent is checked no more often than every 15 minutes. A helper
execution is not proof of installation. Use HVMC's last-reported launcher
version to verify enrollment results when the launcher next sends its heartbeat.
Logs for the repair are in the target user's HVMC UpdateAgent directory.

Only enrolled SuperWall devices with an existing standard HVMC installation
are eligible. Older SuperWall clients must receive 0.5.24 through their existing
verified update channel. The existing SuperWall installation/update policies
and elevation requirements are unchanged. Offline PCs, failed enrollments,
portable or non-standard installations, and PCs without either functional
agent cannot be reached solely by the server.
