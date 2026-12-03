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
#      asks for the rest; required values are marked with *. The FEIDE
#      contact address starts as feide@<domain>. A value that passed its
#      check is marked ok in green
#   3. writes the registration email to Sikt to
#      feide_registration_<domain>.eml in the current directory, ready to
#      open in a mail client, and prints it with step 1: send it
#   4. prints the next steps from 2 on, then the build_iso.sh command and
#      the virt-install command last
#
# Nothing is sent and nothing on the system is changed apart from the
# .eml file, the feide_sshkey_<domain>.pub file when an SSH key is pasted
# into the form (build_iso.sh takes key files only) and the
# feide_eab_hmac_<domain>.key file when the certificate fields are filled
# in (mode 0600, so the HMAC key is on no command line and is never
# printed). All go in the current directory. The AD join password is
# never asked for: the installer asks for it.
#
# The SSH key field turns green for half a second every time it comes to
# hold a valid key: the key found at the start, a file from the picker, a
# path typed by hand or a pasted key. An address typed with its prefix
# fills the netmask, and the gateway of this host is filled in when it is
# in the subnet of that address.
#
# Form keys:
#   Up, Down, Tab, Shift+Tab   move between fields
#   Left, Right, Home, End     move inside a field
#   Backspace, Delete          delete a character
#   Enter, Left, Right         switch a yes/no field
#   Enter                      on the SSH key field: pick a file,
#                              starting in the current directory; on
#                              any other field: next field
#   F10 or Ctrl+D              done
#   Esc                        quit without output
#
# Requires: python3 (standard library only), feide_registration.py in the
# same directory, bind-utils (dig), curl and jq (for discover_domain.sh
# and brreg_lookup.sh). Run from anywhere; the scripts next to it are
# found from its own path.
#
# Usage:
#   scripts/register_org_with_sikt.py

import curses
import os
import sys
import textwrap
from typing import List, Optional

import feide_registration
from feide_registration import Field

REGISTER_ORG_WITH_SIKT_RULE = "-" * 72
REGISTER_ORG_WITH_SIKT_KEYS = "Up/Down: move fields |  F10 or Ctrl+D: done | Esc: quit"
# Lines of help under the fields.
REGISTER_ORG_WITH_SIKT_HELP_ROWS = 3
# How long the SSH key field waits for the typing or pasting to stop
# before it flashes, in milliseconds.
REGISTER_ORG_WITH_SIKT_QUIET = 200


class TerminalStyle(feide_registration.Style):
    """ANSI codes, none when standard output is not a terminal."""

    def __init__(self, enabled: bool) -> None:
        self.bold = "\033[1m" if enabled else ""
        self.cyan = "\033[36m" if enabled else ""
        self.reset = "\033[0m" if enabled else ""

    def strong(self, text: str) -> str:
        return self.bold + text + self.reset

    def number(self, text: str) -> str:
        return self.bold + self.cyan + text + self.reset

    def account(self, text: str) -> str:
        return self.bold + text + self.reset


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
        self.rows = 1
        self.message = ""
        self.label_width = max(len(field.label) for field in fields) + 4
        self.value_width = 10
        self.host_gateway = feide_registration.feide_registration_discover_gateway()
        self.filled_gateway = ""
        self.flashed = ""

    def colours(self) -> None:
        curses.start_color()
        curses.use_default_colors()
        curses.init_pair(1, curses.COLOR_WHITE, curses.COLOR_BLUE)
        curses.init_pair(2, curses.COLOR_BLACK, curses.COLOR_CYAN)
        curses.init_pair(3, curses.COLOR_RED, -1)
        curses.init_pair(4, curses.COLOR_GREEN, -1)
        curses.init_pair(5, -1, -1)
        curses.init_pair(6, curses.COLOR_BLACK, curses.COLOR_GREEN)

    def field(self, key: str) -> Field:
        return next(field for field in self.fields if field.key == key)

    def field_y(self, index: int) -> int:
        return index - self.top + 2

    def shown_value(self, index: int) -> str:
        field = self.fields[index]
        if field.kind == "toggle":
            return "< %s >" % field.value
        value = "*" * len(field.value) if field.kind == "secret" else field.value
        if index == self.current and self.cursor > self.value_width - 1:
            return value[self.cursor - self.value_width + 1:]
        return value

    def draw(self) -> None:
        height, width = self.screen.getmaxyx()
        self.screen.erase()
        title = " FEIDE-in-a-box: new organisation "
        self.screen.addnstr(0, 0, title.ljust(width), width - 1, curses.color_pair(1) | curses.A_BOLD)
        self.rows = max(1, height - 4 - REGISTER_ORG_WITH_SIKT_HELP_ROWS)
        if self.current < self.top:
            self.top = self.current
        if self.current >= self.top + self.rows:
            self.top = self.current - self.rows + 1
        self.value_width = max(10, min(60, width - self.label_width - 5))
        errors = feide_registration.feide_registration_errors(self.fields)
        for index in range(self.top, min(len(self.fields), self.top + self.rows)):
            field = self.fields[index]
            y = self.field_y(index)
            marker = "*" if field.required else " "
            self.screen.addnstr(y, 1, marker, 1, curses.color_pair(3) | curses.A_BOLD)
            self.screen.addnstr(y, 3, field.label, self.label_width - 3)
            error = errors[field.key]
            attribute = curses.color_pair(2) if index == self.current else curses.A_UNDERLINE
            self.screen.addnstr(y, self.label_width, self.shown_value(index).ljust(self.value_width), self.value_width, attribute)
            # ok only for a value that passed its check.
            state = " !" if error else " ok" if feide_registration.feide_registration_validated(field) else ""
            self.screen.addnstr(y, self.label_width + self.value_width, state, max(0, width - self.label_width - self.value_width - 1), curses.color_pair(3 if error else 4))
        field = self.fields[self.current]
        error = errors[field.key]
        help_text = feide_registration.feide_registration_help(field) if not error else field.label + " " + error
        help_lines = textwrap.wrap(help_text, max(10, width - 3))[:REGISTER_ORG_WITH_SIKT_HELP_ROWS] or [""]
        help_y = height - 2 - REGISTER_ORG_WITH_SIKT_HELP_ROWS
        for row, line in enumerate(help_lines):
            self.screen.addnstr(help_y + row, 1, line, width - 2, curses.color_pair(3) if error else curses.A_DIM)
        if field.warning and not error:
            last = len(help_lines) - 1
            if len(help_lines[last]) + 2 + len(field.warning) < width - 2:
                self.screen.addnstr(help_y + last, 2 + len(help_lines[last]), field.warning, width - 3 - len(help_lines[last]), curses.color_pair(3) | curses.A_BOLD | curses.A_BLINK)
            elif last + 1 < REGISTER_ORG_WITH_SIKT_HELP_ROWS:
                self.screen.addnstr(help_y + last + 1, 1, field.warning, width - 2, curses.color_pair(3) | curses.A_BOLD | curses.A_BLINK)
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

    def flash_field(self, index: int) -> None:
        """Takes the index of a field. Shows it in green for half a
        second; only that field changes on the screen. Does nothing when
        the field is scrolled off the screen."""
        if not self.top <= index < self.top + self.rows:
            return
        self.screen.addnstr(self.field_y(index), self.label_width, self.shown_value(index).ljust(self.value_width), self.value_width, curses.color_pair(6) | curses.A_BOLD)
        self.screen.refresh()
        curses.napms(500)

    def read_key(self):
        """Returns the next key. Before that, when the SSH key field holds
        a valid key it has not flashed for yet, waits for the typing or
        pasting to stop and flashes the field; this covers the key found
        at the start, the file picker, a typed path and a pasted key."""
        index = next(index for index, field in enumerate(self.fields) if field.kind == "sshkey")
        field = self.fields[index]
        value = field.value.strip()
        if not feide_registration.feide_registration_validated(field):
            self.flashed = ""
        elif value != self.flashed:
            self.screen.timeout(REGISTER_ORG_WITH_SIKT_QUIET)
            try:
                key = self.screen.get_wch()
            except curses.error:
                key = None
            finally:
                self.screen.timeout(-1)
            if key is not None:
                return key
            self.flashed = value
            self.flash_field(index)
            self.draw()
        return self.screen.get_wch()

    def move(self, step: int) -> None:
        self.current = (self.current + step) % len(self.fields)
        self.cursor = len(self.fields[self.current].value)

    def edited(self, field: Field) -> None:
        """Runs after every change to a text field: an address with its
        prefix fills the netmask, and the gateway of this host fills the
        gateway field when it is in the subnet of the address and the
        field is empty or still holds what was filled in before."""
        if field.key == "ip":
            netmask = feide_registration.feide_registration_netmask_from(field.value)
            if netmask is not None:
                self.field("netmask").value = netmask
        if field.key in ("ip", "netmask") and self.host_gateway:
            gateway = self.field("gateway")
            if gateway.value.strip() in ("", self.filled_gateway):
                found = feide_registration.feide_registration_gateway_for(self.field("ip").value, self.field("netmask").value, self.host_gateway)
                gateway.value = found or ""
                self.filled_gateway = found or ""

    def run(self) -> bool:
        """Returns True when the form is done with every value valid, False
        when the user quits."""
        self.colours()
        self.screen.keypad(True)
        while True:
            self.draw()
            key = self.read_key()
            field = self.fields[self.current]
            self.message = ""
            if field.kind == "toggle" and key in ("\n", curses.KEY_ENTER, curses.KEY_LEFT, curses.KEY_RIGHT):
                field.value = "no" if field.value == "yes" else "yes"
            elif field.kind == "sshkey" and key in ("\n", curses.KEY_ENTER):
                picked = register_org_with_sikt_pick_file(self.screen, os.getcwd())
                if picked is not None:
                    field.value = picked
                    self.cursor = len(picked)
                    # A file picked again flashes again.
                    self.flashed = ""
            elif key in (curses.KEY_DOWN, "\t", "\n", curses.KEY_ENTER):
                self.move(1)
            elif key in (curses.KEY_UP, curses.KEY_BTAB):
                self.move(-1)
            elif key == "\x1b":
                return False
            elif key in (curses.KEY_F10, "\x04"):
                errors = feide_registration.feide_registration_errors(self.fields)
                bad = [index for index, item in enumerate(self.fields) if errors[item.key]]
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
                    field.value = field.value[:self.cursor - 1] + field.value[self.cursor:]
                    self.cursor -= 1
                    self.edited(field)
            elif key == curses.KEY_DC:
                field.value = field.value[:self.cursor] + field.value[self.cursor + 1:]
                self.edited(field)
            elif isinstance(key, str) and key.isprintable():
                field.value = field.value[:self.cursor] + key + field.value[self.cursor:]
                self.cursor += 1
                self.edited(field)


def register_org_with_sikt_main() -> int:
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print("%s: needs a terminal" % sys.argv[0], file=sys.stderr)
        return 2
    fields = feide_registration.feide_registration_fields(lambda text: print(text, flush=True))
    # The contact address starts as feide@<domain>, in this form only.
    values_by_key = {field.key: field for field in fields}
    if values_by_key["domain"].value and not values_by_key["org_mail"].value:
        values_by_key["org_mail"].value = "feide@" + values_by_key["domain"].value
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
    if values["acme_eab_hmac"]:
        values["acme_eab_hmac_file"] = os.path.abspath(feide_registration.feide_registration_hmac_file_name(values))
        with os.fdopen(os.open(values["acme_eab_hmac_file"], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as hmac_file:
            hmac_file.write(values["acme_eab_hmac"] + "\n")
        os.chmod(values["acme_eab_hmac_file"], 0o600)
    message = feide_registration.feide_registration_email(values)
    path = os.path.abspath(feide_registration.feide_registration_eml_file_name(values))
    with open(path, "wb") as eml:
        eml.write(bytes(message))
    print()
    print(REGISTER_ORG_WITH_SIKT_RULE)
    print()
    print(style.strong("DEAR USER: YOU RAN ME, CONGRATS, HERE IS WHAT TO DO NEXT:"))
    print()
    print("Registration email, written to %s:" % path)
    print(feide_registration.feide_registration_send_step(style))
    print()
    print("To: %s" % message["To"])
    print("Subject: %s" % message["Subject"])
    print()
    print(message.get_content().rstrip("\n"))
    print()
    print(REGISTER_ORG_WITH_SIKT_RULE)
    print()
    print(feide_registration.feide_registration_instructions(values, style))
    print()
    print(REGISTER_ORG_WITH_SIKT_RULE)
    print()
    print(style.strong("To build the ISO, copy and paste the following command. Requires root where you will run it:"))
    print(feide_registration.feide_registration_build_command(values))
    print()
    print(REGISTER_ORG_WITH_SIKT_RULE)
    print()
    print(style.strong("If you use libvirt, copy and paste the following command to create the VM:"))
    print(feide_registration.feide_registration_virt_install_command(values))
    return 0


if __name__ == "__main__":
    sys.exit(register_org_with_sikt_main())
