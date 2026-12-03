#!/bin/bash
# removes the units and styx-run, the wine prefix is left for you to delete
systemctl --user disable --now styx-proxy.socket 2>/dev/null
systemctl --user stop styx-proxy.service styx.service 2>/dev/null
rm -f ~/.config/systemd/user/styx.service ~/.config/systemd/user/styx-proxy.service ~/.config/systemd/user/styx-proxy.socket ~/.local/bin/styx-run
systemctl --user daemon-reload
echo "units removed. the prefix is still there, delete it yourself if you want:"
echo "  rm -rf ~/.local/share/wineprefixes/styx"
