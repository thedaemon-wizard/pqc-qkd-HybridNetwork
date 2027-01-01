"""Runs a program that wants a terminal, in one: in_a_terminal.py PROGRAM ARGUMENT... It answers each pause with the Enter key, a few times, and stops the program after twenty seconds."""
import fcntl
import os
import pty
import select
import struct
import sys
import termios
import time

pid, fd = pty.fork()
if pid == 0:
    fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("4H", 24, 80, 0, 0))  # Mutt does not start in a terminal without a size
    os.execvp(sys.argv[1], sys.argv[1:])
end, left = time.monotonic() + 20, 5
while time.monotonic() < end:
    if select.select([fd], [], [], 0.5)[0]:
        try:
            sys.stdout.buffer.write(os.read(fd, 4096))
        except OSError:  # it has ended
            break
    elif left:
        left -= os.write(fd, b"\r")
os.kill(pid, 9)
