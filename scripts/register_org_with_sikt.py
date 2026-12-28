#!/usr/bin/python3 -B
# scripts/register_org_with_sikt.py
#
# Registration form for a new FEIDE-in-a-box organisation, in the
# terminal. Runs on the build host, before the ISO is built. Everything
# that is not the terminal (discovery, fields, checks, email, next steps,
# commands) is in feide_registration.py next to it, so a web front end
# can use the same code.
#
# Copyright (C) 2026 Norwegian Veterinary Institute (Veterinærinstituttet)
# Author: George Marselis <george.marselis@vetinst.no>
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
#      asks for the rest. Required values are marked with *. The FEIDE
#      contact address starts as feide@<domain>. A value that passed its
#      check is marked ok in green
#   3. writes the registration email to Sikt to
#      feide_registration_<domain>.eml in the current directory, ready to
#      open in a mail client
#   4. prints the values, then step 1 (send the email) with the email,
#      then the path of the .eml file and the next steps from 2 on, then
#      the build_iso.py command, the boot commands for the value of
#      "Boot from" (virt-install, PowerCLI or VBoxManage), the note
#      about booting the ISO and the commands that remove the ISO last.
#      On a KVM hypervisor that offers AMD SEV the virt-install command
#      encrypts the memory of the host; on one with an AMD EPYC
#      processor that does not, the line above the command says how to
#      switch it on
#      With "Boot from" at container, a host that already runs Docker,
#      it prints the join_domain.sh and prefill_env.sh commands in their
#      place: no ISO is built
#
# Nothing is sent and nothing on the system is changed apart from the
# .eml file, the feide_sshkey_<domain>.pub file when an SSH key is pasted
# into the form (build_iso.py takes key files only) and the
# feide_eab_hmac_<domain>.key file when the certificate fields are filled
# in (mode 0600, so the HMAC key is on no command line and is never
# printed). All go in the current directory. The AD join password is
# never asked for: the installer asks for it.
#
# The SSH key field turns green for half a second every time it comes to
# hold a valid key: the key found at the start, a file from the picker, a
# path typed by hand or a pasted key. An address typed with its prefix
# fills the netmask. The gateway of this host is filled in when it is in
# the subnet of that address.
#
# With "Boot from" at container the fields nothing reads are greyed out,
# marked with a dash and take no keys, and an empty IPv4 field gets the
# address of this machine.
#
# Form keys:
#   Up, Down, Tab, Shift+Tab   move between fields
#   Left, Right, Home, End     move inside a field
#   Backspace, Delete          delete a character
#   Ctrl+W                     empty the field
#   Enter, Left, Right         switch a yes/no field
#   Enter                      on the SSH key field: pick a file. The
#                              picker starts in the directory typed in
#                              the field or in the current directory.
#                              On any other field: next field
#   F10 or Ctrl+D              done
#
# Leaving the Repository or the Branch field, with ENTER or by moving
# out of it, asks the repository whether the branch exists; a branch it
# does not have marks the Branch field as wrong. F10 asks once more.
#   Esc                        quit without output
#
# File picker keys:
#   Up, Down, Page Up, Page Down, Home, End   move around the list
#   Enter                                     open a directory or pick a file
#   Backspace                                 up one directory
#   Esc                                       back to the form
#
# The first line carries -B: Python writes no compiled modules, not to
# scripts/__pycache__ and not to a directory in /tmp, where another
# user of the machine could plant compiled code for this script to run.
#
# Everything printed after the form is wrapped at 74 columns, except the
# build_iso.py command, the boot commands and the commands that remove the
# ISO, which stay on one line each so they can be copied and pasted.
#
# Requires: python3 (standard library only), feide_registration.py in the
# same directory, bind-utils (dig), curl and jq (for discover_domain.sh
# and brreg_lookup.sh). Run from anywhere: the scripts next to it are
# found from its own path.
#
# Usage:
#   scripts/register_org_with_sikt.py

import curses
import os
import re
import sys
import textwrap
from typing import List, Optional, Tuple

import feide_checks
import feide_registration
from feide_registration import Field

REGISTER_ORG_WITH_SIKT_RULE = "-" * 72
# Width of everything printed after the form, except the two commands.
REGISTER_ORG_WITH_SIKT_WIDTH = 74
REGISTER_ORG_WITH_SIKT_ANSI = re.compile(r"\x1b\[[0-9;]*m")
REGISTER_ORG_WITH_SIKT_KEYS = "Up/Down: move fields |  F10 or Ctrl+D: done | Esc: quit"
# Lines of help under the fields.
REGISTER_ORG_WITH_SIKT_HELP_ROWS = 6
# How long the SSH key field waits for the typing or pasting to stop
# before it flashes, in milliseconds.
REGISTER_ORG_WITH_SIKT_QUIET = 200


class TerminalStyle(feide_registration.Style):
    """ANSI codes, none when standard output is not a terminal."""

    def __init__(self, enabled: bool) -> None:
        self.bold = "\033[1m" if enabled else ""
        self.cyan = "\033[36m" if enabled else ""
        self.inverse = "\033[7m" if enabled else ""
        self.italic = "\033[3m" if enabled else ""
        self.reset = "\033[0m" if enabled else ""

    def strong(self, text: str) -> str:
        return self.bold + text + self.reset

    def number(self, text: str) -> str:
        return self.bold + self.cyan + text + self.reset

    def account(self, text: str) -> str:
        return self.bold + text + self.reset

    def heading(self, text: str) -> str:
        return self.bold + self.inverse + text + self.reset

    def emphasis(self, text: str) -> str:
        return self.italic + text + self.reset


def register_org_with_sikt_wrap(text: str, width: int) -> List[List[Tuple[str, str]]]:
    """Takes a help text and a width; returns its lines, each a list of
    (text, style) pieces, the style being "bold", "italic" or "". A line
    break in the text starts a new line, the lines under a bullet ("- ")
    are indented, text between two ** is bold and text between two __ is
    italic."""
    lines: List[List[Tuple[str, str]]] = []
    for paragraph in text.split("\n"):
        indent = "  " if paragraph.startswith("- ") else ""
        words: List[Tuple[str, str]] = []
        spaced = True
        for piece, bold in feide_registration.feide_registration_marked(paragraph):
            # A piece that starts right after the piece before it, with
            # no space between them, continues its last word.
            for number, word in enumerate(piece.split(" ")):
                if number == 0 and word and not spaced:
                    words.append(("\x00" + word, bold))
                elif word:
                    words.append((word, bold))
            spaced = piece.endswith(" ")
        line: List[Tuple[str, str]] = []
        length = 0
        for word, bold in words:
            glued = word.startswith("\x00")
            word = word.lstrip("\x00")
            gap = "" if glued or not line else " "
            if line and length + len(gap) + len(word) > width:
                lines.append(line)
                line = [(indent, "")] if indent else []
                length = len(indent)
                gap = ""
            line.append((gap + word, bold))
            length += len(gap) + len(word)
        lines.append(line)
    return lines


def register_org_with_sikt_start(value: str) -> str:
    """Takes the value of the SSH key field; returns the directory the
    file picker starts in: the directory typed in the field, the
    directory of the file typed there or the nearest directory above a
    path that is typed halfway. Returns the current directory when the
    field holds no absolute path."""
    value = os.path.expanduser(value.strip())
    if not value.startswith("/") or feide_checks.feide_checks_key_type(value) is not None:
        return os.getcwd()
    while value != "/" and not os.path.isdir(value):
        value = os.path.dirname(value) or "/"
    return value


def register_org_with_sikt_pick_file(screen: "curses._CursesWindow", start: str) -> Optional[str]:
    """Takes the curses screen and a directory; shows its directories and
    files and returns the path of the file picked. Returns None on Esc.
    Enter opens a directory or picks a file. Backspace goes up one
    directory. Page Up, Page Down, Home and End move around the list."""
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
        screen.addnstr(height - 1, 0, " Up/Down/PgUp/PgDn/Home/End: move | Enter: open or pick | Backspace: up | Esc: back to the form ".ljust(width), width - 1, curses.color_pair(1))
        screen.refresh()
        key = screen.get_wch()
        if key == "\x1b":
            return None
        if key == curses.KEY_UP:
            selected = max(0, selected - 1)
        elif key == curses.KEY_DOWN:
            selected = min(len(entries) - 1, selected + 1)
        elif key == curses.KEY_PPAGE:
            selected = max(0, selected - rows)
        elif key == curses.KEY_NPAGE:
            selected = min(len(entries) - 1, selected + rows)
        elif key == curses.KEY_HOME:
            selected = 0
        elif key == curses.KEY_END:
            selected = len(entries) - 1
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
        self.filled_netmask = ""
        # The address of this host, looked up the first time "Boot from"
        # turns to container, and what was filled into the IP field then.
        self.host_address: Optional[str] = None
        self.filled_address = ""
        self.flashed = ""
        # Keys of the fields with a default that the user chose to edit.
        self.unlocked: set = set()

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

    def locked(self, field: Field) -> bool:
        """Takes a field; returns True when it holds its default and the
        user has not asked to edit it."""
        return bool(field.default) and field.key not in self.unlocked

    def ask(self, question: str) -> bool:
        """Takes a question; shows it on the message line and returns
        True when the next key is y."""
        self.message = question
        self.draw()
        key = self.screen.get_wch()
        self.message = ""
        return key in ("y", "Y")

    def field_y(self, index: int) -> int:
        return index - self.top + 2

    def shown_value(self, index: int) -> str:
        field = self.fields[index]
        if field.kind in ("toggle", "choice"):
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
        # The fields the current "Boot from" value does not use: greyed
        # out, with no marker and no state.
        unused = feide_registration.feide_registration_unused(self.fields)
        for index in range(self.top, min(len(self.fields), self.top + self.rows)):
            field = self.fields[index]
            y = self.field_y(index)
            marker = "*" if field.required and field.key not in unused else " "
            self.screen.addnstr(y, 1, marker, 1, curses.color_pair(3) | curses.A_BOLD)
            self.screen.addnstr(y, 3, field.label, self.label_width - 3)
            error = errors[field.key]
            attribute = curses.color_pair(2) if index == self.current else curses.A_UNDERLINE
            # A default nobody changed is greyed out.
            if field.key in unused or (field.default and field.value == field.default):
                attribute |= curses.A_DIM
            self.screen.addnstr(y, self.label_width, self.shown_value(index).ljust(self.value_width), self.value_width, attribute)
            # ok only for a value that passed its check. A field that is
            # not used shows a grey dash there.
            state = " -" if field.key in unused else " !" if error else " ok" if feide_registration.feide_registration_validated(field) else ""
            self.screen.addnstr(y, self.label_width + self.value_width, state, max(0, width - self.label_width - self.value_width - 1), curses.A_DIM if field.key in unused else curses.color_pair(3 if error else 4))
        field = self.fields[self.current]
        error = errors[field.key]
        # A fixed field shows its help in every state. Any other field
        # shows the error in place of the help.
        show_error = bool(error) and not field.fixed
        help_text = error if show_error else feide_registration.feide_registration_help(field)
        # A default that is still locked says how to open it; once the
        # user has opened the field the sentence is gone.
        if field.key in unused:
            help_text = feide_registration.FEIDE_REGISTRATION_UNUSED_HELP
        elif not show_error and self.locked(field):
            help_text = (help_text + " " if help_text else "") + "Press ENTER to change it."
        help_lines = register_org_with_sikt_wrap(help_text or "", max(10, width - 3))
        if field.warning and not show_error and field.key not in unused:
            help_lines.append([(field.warning, "bold")])
        help_y = height - 2 - REGISTER_ORG_WITH_SIKT_HELP_ROWS
        for row, line in enumerate(help_lines[:REGISTER_ORG_WITH_SIKT_HELP_ROWS]):
            warning = bool(field.warning) and not show_error and field.key not in unused and row == len(help_lines) - 1
            x = 1
            for piece, bold in line:
                if x >= width - 1:
                    break
                if warning:
                    attribute = curses.color_pair(3) | curses.A_BOLD | curses.A_BLINK
                elif show_error:
                    attribute = curses.color_pair(3)
                else:
                    attribute = curses.A_BOLD if bold == "bold" else getattr(curses, "A_ITALIC", curses.A_UNDERLINE) if bold == "italic" else curses.A_DIM
                self.screen.addnstr(help_y + row, x, piece, width - 1 - x, attribute)
                x += len(piece)
        if self.message:
            self.screen.addnstr(height - 2, 1, self.message.ljust(width - 2), width - 2, curses.color_pair(3) | curses.A_BOLD)
        self.screen.addnstr(height - 1, 0, (" " + REGISTER_ORG_WITH_SIKT_KEYS + " ").ljust(width), width - 1, curses.color_pair(1))
        if field.kind in ("toggle", "choice"):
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
        second. Only that field changes on the screen. Does nothing when
        the field is scrolled off the screen."""
        if not self.top <= index < self.top + self.rows:
            return
        self.screen.addnstr(self.field_y(index), self.label_width, self.shown_value(index).ljust(self.value_width), self.value_width, curses.color_pair(6) | curses.A_BOLD)
        self.screen.refresh()
        curses.napms(500)

    def read_key(self):
        """Returns the next key. Before that, when the SSH key field holds
        a valid key it has not flashed for yet, waits for the typing or
        pasting to stop and flashes the field. This covers the key found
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

    def check_branch(self) -> None:
        """Asks the repository whether the branch exists, when that pair
        has not been asked about yet, and says so while it waits."""
        if feide_registration.feide_registration_branch_lookup_needed(self.fields):
            self.message = "Checking the branch..."
            self.draw()
            feide_registration.feide_registration_lookup_branch(self.fields)
            self.message = ""

    def move(self, step: int) -> None:
        if self.fields[self.current].key in ("repo", "branch"):
            self.check_branch()
        self.current = (self.current + step) % len(self.fields)
        self.cursor = len(self.fields[self.current].value)

    def edited(self, field: Field) -> None:
        """Runs after every change to a text field: an address with its
        prefix fills the netmask. The netmask is emptied again when the
        prefix is gone and the netmask still holds what was filled in. The
        gateway of this host fills the gateway field when it is in the
        subnet of the address and the field is empty or still holds what
        was filled in before."""
        if field.key == "ip":
            netmask_field = self.field("netmask")
            netmask = feide_registration.feide_registration_netmask_from(field.value)
            if netmask is not None:
                netmask_field.value = netmask
                self.filled_netmask = netmask
            elif self.filled_netmask and netmask_field.value.strip() == self.filled_netmask:
                netmask_field.value = ""
                self.filled_netmask = ""
        if field.key in ("ip", "netmask") and self.host_gateway:
            gateway = self.field("gateway")
            if gateway.value.strip() in ("", self.filled_gateway):
                found = feide_registration.feide_registration_gateway_for(self.field("ip").value, self.field("netmask").value, self.host_gateway)
                gateway.value = found or ""
                self.filled_gateway = found or ""

    def boot_from_changed(self) -> None:
        """Runs after every change of "Boot from". With container an empty
        IP field gets the address of this host, where the form most likely
        runs. With any other value the field is emptied again when it
        still holds what was filled in."""
        address = self.field("ip")
        if self.field("boot_from").value == "container":
            if not address.value.strip():
                if self.host_address is None:
                    self.host_address = feide_registration.feide_registration_discover_address()
                address.value = self.host_address
                self.filled_address = self.host_address
        elif self.filled_address and address.value.strip() == self.filled_address:
            address.value = ""
            self.filled_address = ""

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
            # A field the current "Boot from" value does not use takes no
            # keys: ENTER moves on and the keys that move, leave or finish
            # work as everywhere.
            unused = field.key in feide_registration.feide_registration_unused(self.fields)
            if unused and key in ("\n", curses.KEY_ENTER):
                self.move(1)
            elif unused and key not in (curses.KEY_DOWN, "\t", curses.KEY_UP, curses.KEY_BTAB, "\x1b", curses.KEY_F10, "\x04", curses.KEY_RESIZE):
                self.message = feide_registration.FEIDE_REGISTRATION_UNUSED_HELP
            elif field.kind == "toggle" and key in ("\n", curses.KEY_ENTER, curses.KEY_LEFT, curses.KEY_RIGHT):
                field.value = "no" if field.value == "yes" else "yes"
            elif field.kind == "choice" and key in ("\n", curses.KEY_ENTER, curses.KEY_LEFT, curses.KEY_RIGHT):
                # ENTER and right step forward through the choices, left
                # steps back; both wrap around.
                step = -1 if key == curses.KEY_LEFT else 1
                position = field.choices.index(field.value) if field.value in field.choices else 0
                field.value = field.choices[(position + step) % len(field.choices)]
                if field.key == "boot_from":
                    self.boot_from_changed()
            elif field.kind == "sshkey" and key in ("\n", curses.KEY_ENTER):
                picked = register_org_with_sikt_pick_file(self.screen, register_org_with_sikt_start(field.value))
                if picked is not None:
                    field.value = picked
                    self.cursor = len(picked)
                    # A file picked again flashes again.
                    self.flashed = ""
            elif self.locked(field) and key in ("\n", curses.KEY_ENTER):
                if self.ask("Do you want to edit the default? (y/n)"):
                    self.unlocked.add(field.key)
                    self.cursor = len(field.value)
                else:
                    self.move(1)
            elif key in (curses.KEY_DOWN, "\t", "\n", curses.KEY_ENTER):
                self.move(1)
            elif key in (curses.KEY_UP, curses.KEY_BTAB):
                self.move(-1)
            elif key == "\x1b":
                return False
            elif key in (curses.KEY_F10, "\x04"):
                self.check_branch()
                errors = feide_registration.feide_registration_errors(self.fields)
                bad = [index for index, item in enumerate(self.fields) if errors[item.key]]
                if not bad:
                    return True
                self.current = bad[0]
                self.cursor = len(self.fields[self.current].value)
                self.message = "%s found! Cursor moved to the first field found that has a problem." % ("1 error" if len(bad) == 1 else "%d errors" % len(bad))
            elif key == curses.KEY_RESIZE or field.kind in ("toggle", "choice"):
                pass
            elif self.locked(field):
                self.message = "This is the default. Press ENTER to edit it."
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
            elif key == "\x17":
                # Ctrl+W empties the field.
                field.value = ""
                self.cursor = 0
                self.edited(field)
            elif isinstance(key, str) and key.isprintable():
                if field.lower:
                    key = key.lower()
                field.value = field.value[:self.cursor] + key + field.value[self.cursor:]
                self.cursor += 1
                self.edited(field)


def register_org_with_sikt_visible(text: str) -> int:
    """Takes text; returns its length on the screen, ANSI codes left out."""
    return len(REGISTER_ORG_WITH_SIKT_ANSI.sub("", text))


def register_org_with_sikt_wrap_line(line: str, width: int = REGISTER_ORG_WITH_SIKT_WIDTH) -> List[str]:
    """Takes one line of output; returns it broken into lines no wider
    than width. A continuation line starts under the text: after the
    indent or after a "1." or "-" marker. A word longer than a line is
    cut. A "Label:  value" line of the summary (two spaces or more after
    the colon) is returned whole, so a long path or URL stays in one
    piece. A command (a line that starts with "sudo " after its indent)
    is returned whole too, so a paste runs all of it."""
    if register_org_with_sikt_visible(line) <= width:
        return [line]
    lead = len(line) - len(line.lstrip(" "))
    rest = line[lead:]
    if rest.startswith("sudo "):
        return [line]
    plain = REGISTER_ORG_WITH_SIKT_ANSI.sub("", rest)
    label = re.match(r"([^\s:-][^:]*:)( {2,})(?=\S)", rest) if lead else None
    if label is not None:
        return [line]
    if re.match(r"(\d+\.|-) ", plain):
        marker, text = rest.split(" ", 1)
        prefix = " " * lead + marker + " "
    else:
        prefix = " " * lead
        text = rest
    hang = register_org_with_sikt_visible(prefix)
    room = max(10, width - hang)
    lines: List[str] = []
    current = prefix
    length = hang
    for word in text.split(" "):
        if not word:
            continue
        while register_org_with_sikt_visible(word) > room:
            if length > hang:
                lines.append(current)
                current, length = " " * hang, hang
            lines.append(current + word[:room])
            word = word[room:]
            current, length = " " * hang, hang
        size = register_org_with_sikt_visible(word)
        if length > hang and length + 1 + size > width:
            lines.append(current)
            current, length = " " * hang, hang
        if length > hang:
            current += " "
            length += 1
        current += word
        length += size
    if length > hang or not lines:
        lines.append(current)
    return lines


def register_org_with_sikt_print(text: str = "") -> None:
    """Prints text, every line wrapped at REGISTER_ORG_WITH_SIKT_WIDTH."""
    for line in text.split("\n"):
        for part in register_org_with_sikt_wrap_line(line):
            print(part)


def register_org_with_sikt_main() -> int:
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print("%s: needs a terminal" % sys.argv[0], file=sys.stderr)
        return 2
    fields = feide_registration.feide_registration_fields(lambda text: print(text, flush=True))
    # The contact address starts as feide@<domain>, in this form only.
    values_by_key = {field.key: field for field in fields}
    if values_by_key["domain"].value and not values_by_key["org_mail"].value:
        values_by_key["org_mail"].value = "feide@" + values_by_key["domain"].value
    if values_by_key["domain"].value and not values_by_key["contact_email"].value:
        values_by_key["contact_email"].value = "feide@" + values_by_key["domain"].value
    os.environ.setdefault("ESCDELAY", "25")
    done = curses.wrapper(lambda screen: Form(screen, fields).run())
    if not done:
        print("Aborting, no file written", file=sys.stderr)
        return 1
    style = TerminalStyle(sys.stdout.isatty())
    values = feide_registration.feide_registration_values(fields)
    # A host that already runs Docker uses no SSH key and no HMAC key:
    # neither file is written.
    container = feide_registration.feide_registration_is_container(values)
    pasted = None if container else feide_registration.feide_registration_pasted_key(values)
    if container:
        values["sshkey_file"] = ""
    elif pasted is None:
        values["sshkey_file"] = feide_registration.feide_registration_key_path(values)
    else:
        values["sshkey_file"] = os.path.abspath(feide_registration.feide_registration_key_file_name(values))
        try:
            with open(values["sshkey_file"], "w", encoding="utf-8") as key:
                key.write(pasted)
        except OSError as error:
            print("%s: cannot write the SSH key file %s: %s" % (sys.argv[0], values["sshkey_file"], error), file=sys.stderr)
            return 1
    if values["acme_eab_hmac"] and not container:
        values["acme_eab_hmac_file"] = os.path.abspath(feide_registration.feide_registration_hmac_file_name(values))
        try:
            with os.fdopen(os.open(values["acme_eab_hmac_file"], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as hmac_file:
                hmac_file.write(values["acme_eab_hmac"] + "\n")
            os.chmod(values["acme_eab_hmac_file"], 0o600)
        except OSError as error:
            print("%s: cannot write the HMAC key file %s: %s" % (sys.argv[0], values["acme_eab_hmac_file"], error), file=sys.stderr)
            return 1
    message = feide_registration.feide_registration_email(values)
    path = os.path.abspath(feide_registration.feide_registration_eml_file_name(values))
    try:
        with open(path, "wb") as eml:
            eml.write(bytes(message))
    except OSError as error:
        print("%s: cannot write the email file %s: %s" % (sys.argv[0], path, error), file=sys.stderr)
        return 1
    register_org_with_sikt_print()
    register_org_with_sikt_print(REGISTER_ORG_WITH_SIKT_RULE)
    register_org_with_sikt_print()
    register_org_with_sikt_print(feide_registration.feide_registration_opening(fields, style))
    register_org_with_sikt_print()
    register_org_with_sikt_print(feide_registration.feide_registration_send_step(style))
    register_org_with_sikt_print()
    register_org_with_sikt_print("To: %s" % message["To"])
    register_org_with_sikt_print("Subject: %s" % message["Subject"])
    register_org_with_sikt_print()
    register_org_with_sikt_print(message.get_content().rstrip("\n"))
    register_org_with_sikt_print()
    register_org_with_sikt_print(REGISTER_ORG_WITH_SIKT_RULE)
    register_org_with_sikt_print()
    register_org_with_sikt_print(feide_registration.feide_registration_saved_step(path))
    register_org_with_sikt_print()
    register_org_with_sikt_print(feide_registration.feide_registration_instructions(values, style))
    print("    " + feide_registration.feide_registration_build_command(values))
    # A host that already runs Docker boots no ISO: nothing more to show.
    if feide_registration.feide_registration_is_container(values):
        return 0
    register_org_with_sikt_print()
    register_org_with_sikt_print(REGISTER_ORG_WITH_SIKT_RULE)
    register_org_with_sikt_print()
    commands = feide_registration.feide_registration_boot_commands(values)
    if commands:
        register_org_with_sikt_print(style.strong(feide_registration.feide_registration_boot_heading(values)))
        for command in commands:
            print("    " + command)
        register_org_with_sikt_print()
    register_org_with_sikt_print(feide_registration.feide_registration_boot_step(style))
    register_org_with_sikt_print()
    register_org_with_sikt_print(style.strong(feide_registration.feide_registration_cleanup_heading(values)))
    for command in feide_registration.feide_registration_cleanup_commands(values):
        print("    " + command)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(register_org_with_sikt_main())
    except KeyboardInterrupt:
        # Ctrl-C at any point, in the discovery, the form or the output.
        # curses.wrapper has put the terminal back by the time this runs.
        print("\nControl+C detected, exiting. No data written.", file=sys.stderr)
        sys.exit(130)
