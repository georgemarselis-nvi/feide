#!/usr/bin/python3
# scripts/register_org_with_sikt.py
#
# Registration form for a new FEIDE-in-a-box organisation, in the
# terminal. Runs on the build host, before the ISO is built. Everything
# that is not the terminal (discovery, fields, checks, email, next steps,
# commands) is in feide_registration.py next to it, so a web front end
# can use the same code.
#
# Copyright (C) 2026 George Marselis <george.marselis@vetinst.no>
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
#
# What it does, in order:
#   1. runs the discovery of feide_registration.py: the domain, the name
#      and organisation number, the domain controllers, the DNS servers,
#      the AlmaLinux release of the build host and the SSH public key of
#      the user who runs it
#   2. shows a form with every value, the discovered ones filled in, and
#      asks for the rest; required values are marked with *
#   3. writes the registration email to Sikt to
#      feide_registration_<domain>.eml in the current directory, ready to
#      open in a mail client, and prints it
#   4. prints the next steps, then the build_iso.sh command and the
#      VirtualBox commands last
#
# Nothing is sent and nothing on the system is changed apart from the
# .eml file and, when an SSH key is pasted into the form, the
# feide_sshkey_<domain>.pub file that holds it (build_iso.sh takes key
# files only). Both go in the current directory. The AD join password is
# never asked for: the installer asks for it.
#
# Form keys:
#   Up, Down, Tab, Shift+Tab   move between fields
#   Left, Right, Home, End     move inside a field
#   Backspace, Delete          delete a character
#   Space, Left, Right         switch a yes/no field
#   Enter                      on the SSH key field: pick a file,
#                              starting in the current directory
#   F10 or Ctrl+D              done
#   Esc                        quit without output
#
# Requires: python3 (standard library only), feide_registration.py in the
# same directory, bind-utils (dig), curl and jq (for discover_domain.sh
# and brreg_lookup.sh). The VirtualBox commands it prints need VirtualBox
# and socat on the VirtualBox host. Run from anywhere; the scripts next to
# it are found from its own path.
#
# Usage:
#   scripts/register_org_with_sikt.py

import curses
import os
import sys
from typing import List, Optional

import feide_registration
from feide_registration import Field

REGISTER_ORG_WITH_SIKT_RULE = "-" * 72
REGISTER_ORG_WITH_SIKT_KEYS = "Up/Down: move fields |  F10 or Ctrl+D: done | Esc: quit"


class TerminalStyle(feide_registration.Style):
    """ANSI codes, none when standard output is not a terminal."""

    def __init__(self, enabled: bool) -> None:
        self.bold = "\033[1m" if enabled else ""
        self.inverse = "\033[7m" if enabled else ""
        self.cyan = "\033[36m" if enabled else ""
        self.reset = "\033[0m" if enabled else ""

    def strong(self, text: str) -> str:
        return self.bold + text + self.reset

    def number(self, text: str) -> str:
        return self.bold + self.cyan + text + self.reset

    def account(self, text: str) -> str:
        return self.bold + self.inverse + text + self.reset


def register_org_with_sikt_pick_file(screen: "curses._CursesWindow", start: str) -> Optional[str]:
    """Takes the curses screen and a directory; shows its directories and
    files and returns the path of the file picked, or None on Esc. Enter
    opens a directory or picks a file; Backspace goes up one directory."""
    directory = os.path.abspath(start)
    selected = 0
    top = 0
    while True:
        try:
            names = sorted(os.listdir(directory), key=lambda name: (not os.path.isdir(os.path.join(directory, name)), name.lower()))
        except OSError:
            names = []
        entries = [".."] + names
        selected = min(selected, len(entries) - 1)
        height, width = screen.getmaxyx()
        rows = max(1, height - 4)
        if selected < top:
            top = selected
        if selected >= top + rows:
            top = selected - rows + 1
        screen.erase()
        screen.addnstr(0, 0, (" Pick the SSH public key file: " + directory + " ").ljust(width), width - 1, curses.color_pair(1) | curses.A_BOLD)
        for row, index in enumerate(range(top, min(len(entries), top + rows))):
            name = entries[index]
            shown = name + "/" if name == ".." or os.path.isdir(os.path.join(directory, name)) else name
            attribute = curses.color_pair(2) if index == selected else curses.A_NORMAL
            screen.addnstr(row + 2, 2, shown.ljust(width - 4), width - 4, attribute)
        screen.addnstr(height - 1, 0, " Up/Down: move | Enter: open or pick | Backspace: up | Esc: back to the form ".ljust(width), width - 1, curses.color_pair(1))
        screen.refresh()
        key = screen.get_wch()
        if key == "\x1b":
            return None
        if key == curses.KEY_UP:
            selected = max(0, selected - 1)
        elif key == curses.KEY_DOWN:
            selected = min(len(entries) - 1, selected + 1)
        elif key in (curses.KEY_BACKSPACE, "\x7f", "\b"):
            directory = os.path.dirname(directory) or "/"
            selected = 0
            top = 0
        elif key in ("\n", curses.KEY_ENTER):
            path = os.path.normpath(os.path.join(directory, entries[selected]))
            if os.path.isdir(path):
                directory = path
                selected = 0
                top = 0
            else:
                return path


class Form:
    """A curses form over a list of fields."""

    def __init__(self, screen: "curses._CursesWindow", fields: List[Field]) -> None:
        self.screen = screen
        self.fields = fields
        self.current = 0
        self.cursor = len(fields[0].value)
        self.top = 0
        self.message = ""
        self.label_width = max(len(field.label) for field in fields) + 4
        self.value_width = 10

    def colours(self) -> None:
        curses.start_color()
        curses.use_default_colors()
        curses.init_pair(1, curses.COLOR_WHITE, curses.COLOR_BLUE)
        curses.init_pair(2, curses.COLOR_BLACK, curses.COLOR_CYAN)
        curses.init_pair(3, curses.COLOR_RED, -1)
        curses.init_pair(4, curses.COLOR_GREEN, -1)
        curses.init_pair(5, -1, -1)
        curses.init_pair(6, curses.COLOR_BLACK, curses.COLOR_GREEN)

    def field_y(self, index: int) -> int:
        return index - self.top + 2

    def shown_value(self, index: int) -> str:
        field = self.fields[index]
        if field.kind == "toggle":
            return "< %s >" % field.value
        if index == self.current and self.cursor > self.value_width - 1:
            return field.value[self.cursor - self.value_width + 1:]
        return field.value

    def draw(self) -> None:
        height, width = self.screen.getmaxyx()
        self.screen.erase()
        title = " FEIDE-in-a-box: new organisation "
        self.screen.addnstr(0, 0, title.ljust(width), width - 1, curses.color_pair(1) | curses.A_BOLD)
        rows = max(1, height - 5)
        if self.current < self.top:
            self.top = self.current
        if self.current >= self.top + rows:
            self.top = self.current - rows + 1
        self.value_width = max(10, min(60, width - self.label_width - 5))
        for index in range(self.top, min(len(self.fields), self.top + rows)):
            field = self.fields[index]
            y = self.field_y(index)
            marker = "*" if field.required else " "
            self.screen.addnstr(y, 1, marker, 1, curses.color_pair(3) | curses.A_BOLD)
            self.screen.addnstr(y, 3, field.label, self.label_width - 3)
            error = feide_registration.feide_registration_error(field)
            attribute = curses.color_pair(2) if index == self.current else curses.A_UNDERLINE
            self.screen.addnstr(y, self.label_width, self.shown_value(index).ljust(self.value_width), self.value_width, attribute)
            state = " !" if error else " ok" if field.value.strip() else ""
            self.screen.addnstr(y, self.label_width + self.value_width, state, max(0, width - self.label_width - self.value_width - 1), curses.color_pair(3 if error else 4))
        field = self.fields[self.current]
        error = feide_registration.feide_registration_error(field)
        help_line = field.help_text if not error else field.label + " " + error
        self.screen.addnstr(height - 3, 1, help_line.ljust(width - 2), width - 2, curses.color_pair(3) if error else curses.A_DIM)
        if field.warning and not error and len(help_line) + 2 < width - 2:
            self.screen.addnstr(height - 3, 2 + len(help_line), field.warning, width - 3 - len(help_line), curses.color_pair(3) | curses.A_BOLD | curses.A_BLINK)
        if self.message:
            self.screen.addnstr(height - 2, 1, self.message.ljust(width - 2), width - 2, curses.color_pair(3) | curses.A_BOLD)
        self.screen.addnstr(height - 1, 0, (" " + REGISTER_ORG_WITH_SIKT_KEYS + " ").ljust(width), width - 1, curses.color_pair(1))
        if field.kind == "toggle":
            curses.curs_set(0)
        else:
            curses.curs_set(1)
            try:
                self.screen.move(self.field_y(self.current), self.label_width + min(self.cursor, self.value_width - 1))
            except curses.error:
                pass
        self.screen.refresh()

    def flash_field(self) -> None:
        """Shows the current field in green for half a second; only that
        field changes on the screen."""
        self.screen.addnstr(self.field_y(self.current), self.label_width, self.shown_value(self.current).ljust(self.value_width), self.value_width, curses.color_pair(6) | curses.A_BOLD)
        self.screen.refresh()
        curses.napms(500)

    def move(self, step: int) -> None:
        self.current = (self.current + step) % len(self.fields)
        self.cursor = len(self.fields[self.current].value)

    def edited(self, field: Field, found_before: bool) -> None:
        """Runs after every change to a text field: an address with its
        prefix fills the netmask, and a key file typed by hand flashes its
        field once it is found."""
        if field.key == "ip":
            netmask = feide_registration.feide_registration_netmask_from(field.value)
            if netmask is not None:
                for other in self.fields:
                    if other.key == "netmask":
                        other.value = netmask
        if field.kind == "sshkey" and not found_before and feide_registration.feide_registration_key_found(field.value.strip()):
            self.draw()
            self.flash_field()

    def run(self) -> bool:
        """Returns True when the form is done with every value valid, False
        when the user quits."""
        self.colours()
        self.screen.keypad(True)
        while True:
            self.draw()
            key = self.screen.get_wch()
            field = self.fields[self.current]
            self.message = ""
            if field.kind == "toggle" and key in (" ", curses.KEY_LEFT, curses.KEY_RIGHT):
                field.value = "no" if field.value == "yes" else "yes"
            elif field.kind == "sshkey" and key in ("\n", curses.KEY_ENTER):
                picked = register_org_with_sikt_pick_file(self.screen, os.getcwd())
                if picked is not None:
                    field.value = picked
                    self.cursor = len(picked)
            elif key in (curses.KEY_DOWN, "\t", "\n", curses.KEY_ENTER):
                self.move(1)
            elif key in (curses.KEY_UP, curses.KEY_BTAB):
                self.move(-1)
            elif key == "\x1b":
                return False
            elif key in (curses.KEY_F10, "\x04"):
                bad = [index for index, item in enumerate(self.fields) if feide_registration.feide_registration_error(item)]
                if not bad:
                    return True
                self.current = bad[0]
                self.cursor = len(self.fields[self.current].value)
                self.message = "%d value(s) missing or wrong; the first one is selected" % len(bad)
            elif key == curses.KEY_RESIZE or field.kind == "toggle":
                pass
            elif key == curses.KEY_LEFT:
                self.cursor = max(0, self.cursor - 1)
            elif key == curses.KEY_RIGHT:
                self.cursor = min(len(field.value), self.cursor + 1)
            elif key == curses.KEY_HOME:
                self.cursor = 0
            elif key == curses.KEY_END:
                self.cursor = len(field.value)
            elif key in (curses.KEY_BACKSPACE, "\x7f", "\b"):
                if self.cursor > 0:
                    found_before = feide_registration.feide_registration_key_found(field.value.strip())
                    field.value = field.value[:self.cursor - 1] + field.value[self.cursor:]
                    self.cursor -= 1
                    self.edited(field, found_before)
            elif key == curses.KEY_DC:
                found_before = feide_registration.feide_registration_key_found(field.value.strip())
                field.value = field.value[:self.cursor] + field.value[self.cursor + 1:]
                self.edited(field, found_before)
            elif isinstance(key, str) and key.isprintable():
                found_before = feide_registration.feide_registration_key_found(field.value.strip())
                field.value = field.value[:self.cursor] + key + field.value[self.cursor:]
                self.cursor += 1
                self.edited(field, found_before)


def register_org_with_sikt_main() -> int:
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print("%s: needs a terminal" % sys.argv[0], file=sys.stderr)
        return 2
    fields = feide_registration.feide_registration_fields(lambda text: print(text, flush=True))
    os.environ.setdefault("ESCDELAY", "25")
    done = curses.wrapper(lambda screen: Form(screen, fields).run())
    if not done:
        print("%s: quit; nothing written" % sys.argv[0], file=sys.stderr)
        return 1
    style = TerminalStyle(sys.stdout.isatty())
    values = feide_registration.feide_registration_values(fields)
    pasted = feide_registration.feide_registration_pasted_key(values)
    if pasted is None:
        values["sshkey_file"] = feide_registration.feide_registration_key_path(values)
    else:
        values["sshkey_file"] = os.path.abspath(feide_registration.feide_registration_key_file_name(values))
        with open(values["sshkey_file"], "w", encoding="utf-8") as key:
            key.write(pasted)
    message = feide_registration.feide_registration_email(values)
    path = os.path.abspath(feide_registration.feide_registration_eml_file_name(values))
    with open(path, "wb") as eml:
        eml.write(bytes(message))
    print()
    print(REGISTER_ORG_WITH_SIKT_RULE)
    print()
    print(style.strong("DEAR USER: YOU RAN ME, CONGRATS, HERE IS WHAT TO DO NEXT"))
    print()
    print("Registration email, written to %s:" % path)
    print()
    print("To: %s" % message["To"])
    print("Subject: %s" % message["Subject"])
    print()
    print(message.get_content().rstrip("\n"))
    print()
    print(REGISTER_ORG_WITH_SIKT_RULE)
    print()
    print(feide_registration.feide_registration_instructions(values, path, style))
    print()
    print(REGISTER_ORG_WITH_SIKT_RULE)
    print()
    print(style.strong("Build the ISO:"))
    print()
    print(feide_registration.feide_registration_build_command(values))
    print()
    print(REGISTER_ORG_WITH_SIKT_RULE)
    print()
    print(style.strong("if you run virtualbox, this is the command"))
    print()
    for command in feide_registration.feide_registration_virtualbox_commands(values):
        print(command)
    return 0


if __name__ == "__main__":
    sys.exit(register_org_with_sikt_main())
