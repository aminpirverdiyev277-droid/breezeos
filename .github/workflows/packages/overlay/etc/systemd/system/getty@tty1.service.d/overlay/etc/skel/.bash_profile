[ -f "$HOME/.bashrc" ] && . "$HOME/.bashrc"

# BreezeOS: start X automatically on tty1 only
if [ -z "${DISPLAY:-}" ] && [ "$(tty)" = "/dev/tty1" ]; then
  exec startx -- -nolisten tcp
fi
