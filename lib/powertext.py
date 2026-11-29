"""--help for systemd 257's sysvinit-compatible names, verbatim from
pve-ultra (trixie, systemd 257.13-1~deb13u1) on 2026-11-19. All are
systemctl under another argv[0]; each prints its own text on stdout.
"""

HELP = {
    'halt': (
        'halt [OPTIONS...]\n'
        '\n'
        'Halt the system.\n'
        '\n'
        'Options:\n'
        '     --help      Show this help\n'
        '     --halt      Halt the machine\n'
        '  -p --poweroff  Switch off the machine\n'
        '     --reboot    Reboot the machine\n'
        '  -f --force     Force immediate halt/power-off/reboot\n'
        "  -w --wtmp-only Don't halt/power-off/reboot, just write wtmp record\n"
        "  -d --no-wtmp   Don't write wtmp record\n"
        "     --no-wall   Don't send wall message before halt/power-off/reboot\n"
        '\n'
        "This is a compatibility interface, please use the more powerful 'systemctl halt' command instead.\n"
        '\n'
        'See the halt(8) man page for details.\n'),

    'poweroff': (
        'poweroff [OPTIONS...]\n'
        '\n'
        'Power off the system.\n'
        '\n'
        'Options:\n'
        '     --help      Show this help\n'
        '     --halt      Halt the machine\n'
        '  -p --poweroff  Switch off the machine\n'
        '     --reboot    Reboot the machine\n'
        '  -f --force     Force immediate halt/power-off/reboot\n'
        "  -w --wtmp-only Don't halt/power-off/reboot, just write wtmp record\n"
        "  -d --no-wtmp   Don't write wtmp record\n"
        "     --no-wall   Don't send wall message before halt/power-off/reboot\n"
        '\n'
        "This is a compatibility interface, please use the more powerful 'systemctl poweroff' command instead.\n"
        '\n'
        'See the halt(8) man page for details.\n'),

    'reboot': (
        'reboot [OPTIONS...] [ARG]\n'
        '\n'
        'Reboot the system.\n'
        '\n'
        'Options:\n'
        '     --help      Show this help\n'
        '     --halt      Halt the machine\n'
        '  -p --poweroff  Switch off the machine\n'
        '     --reboot    Reboot the machine\n'
        '  -f --force     Force immediate halt/power-off/reboot\n'
        "  -w --wtmp-only Don't halt/power-off/reboot, just write wtmp record\n"
        "  -d --no-wtmp   Don't write wtmp record\n"
        "     --no-wall   Don't send wall message before halt/power-off/reboot\n"
        '\n'
        "This is a compatibility interface, please use the more powerful 'systemctl reboot' command instead.\n"
        '\n'
        'See the halt(8) man page for details.\n'),

    'runlevel': (
        'runlevel [OPTIONS...]\n'
        '\n'
        'Prints the previous and current runlevel of the init system.\n'
        '\n'
        'Options:\n'
        '     --help      Show this help\n'
        '\n'
        'See the runlevel(8) man page for details.\n'),

    'shutdown': (
        'shutdown [OPTIONS...] [TIME] [WALL...]\n'
        '\n'
        'Shut down the system.\n'
        '\n'
        'Options:\n'
        '     --help      Show this help\n'
        '  -H --halt      Halt the machine\n'
        '  -P --poweroff  Power-off the machine\n'
        '  -r --reboot    Reboot the machine\n'
        '  -h             Equivalent to --poweroff, overridden by --halt\n'
        "  -k             Don't halt/power-off/reboot, just send warnings\n"
        "     --no-wall   Don't send wall message before halt/power-off/reboot\n"
        '  -c             Cancel a pending shutdown\n'
        '     --show      Show pending shutdown\n'
        '\n'
        "This is a compatibility interface, please use the more powerful 'systemctl halt',\n"
        "'systemctl poweroff', 'systemctl reboot' commands instead.\n"
        '\n'
        'See the shutdown(8) man page for details.\n'),

    'telinit': (
        'telinit [OPTIONS...] COMMAND\n'
        '\n'
        'Send control commands to the init daemon.\n'
        '\n'
        'Commands:\n'
        '  0              Power-off the machine\n'
        '  6              Reboot the machine\n'
        '  2, 3, 4, 5     Start runlevelX.target unit\n'
        '  1, s, S        Enter rescue mode\n'
        '  q, Q           Reload init daemon configuration\n'
        '  u, U           Reexecute init daemon\n'
        '\n'
        'Options:\n'
        '     --help      Show this help\n'
        "     --no-wall   Don't send wall message before halt/power-off/reboot\n"
        '\n'
        'See the telinit(8) man page for details.\n'),

}
