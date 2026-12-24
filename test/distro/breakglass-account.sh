#!/bin/sh
# Create the break-glass account (03-14) exactly as
# docs/runbooks/host-setup.md 'The break-glass account' says: one arm per
# distribution family, each arm the runbook's block for that family, line
# for line (TestBreakglassAccountRunbook compares them). The distro matrix
# runs it, with the password on standard input:
#
#   sh test/distro/breakglass-account.sh debian|rhel|alpine|arch
#
# Each arm checks that the login shell and sudo are there and that sudoers
# reads /etc/sudoers.d, creates certlease-breakglass with a home and a
# login shell, sets its password from one line of standard input with
# chpasswd (never on a command line), and installs the sudoers drop-in
# "certlease-breakglass ALL=(ALL) ALL" only after visudo -cf accepts it.
# POSIX sh: Alpine has no bash.
set -eu

if [ "$#" -ne 1 ]; then
	echo "usage: $0 debian|rhel|alpine|arch (the password on standard input)" >&2
	exit 2
fi
case "$1" in
debian)
	name=certlease-breakglass
	test -x /bin/bash
	command -v sudo >/dev/null 2>&1
	grep -Eq '^[@#]includedir /etc/sudoers.d[[:space:]]*$' /etc/sudoers
	useradd --create-home --shell /bin/bash "$name"
	IFS= read -r password
	test -n "$password"
	printf '%s:%s\n' "$name" "$password" | chpasswd
	unset password
	printf '%s ALL=(ALL) ALL\n' "$name" >/etc/sudoers.d/.certlease-breakglass.new
	visudo -cf /etc/sudoers.d/.certlease-breakglass.new
	chmod 0440 /etc/sudoers.d/.certlease-breakglass.new
	mv /etc/sudoers.d/.certlease-breakglass.new /etc/sudoers.d/certlease-breakglass
	;;
rhel)
	name=certlease-breakglass
	test -x /bin/bash
	command -v sudo >/dev/null 2>&1
	grep -Eq '^[@#]includedir /etc/sudoers.d[[:space:]]*$' /etc/sudoers
	useradd --create-home --shell /bin/bash "$name"
	IFS= read -r password
	test -n "$password"
	printf '%s:%s\n' "$name" "$password" | chpasswd
	unset password
	printf '%s ALL=(ALL) ALL\n' "$name" >/etc/sudoers.d/.certlease-breakglass.new
	visudo -cf /etc/sudoers.d/.certlease-breakglass.new
	chmod 0440 /etc/sudoers.d/.certlease-breakglass.new
	mv /etc/sudoers.d/.certlease-breakglass.new /etc/sudoers.d/certlease-breakglass
	;;
alpine)
	name=certlease-breakglass
	test -x /bin/sh
	command -v sudo >/dev/null 2>&1
	grep -Eq '^[@#]includedir /etc/sudoers.d[[:space:]]*$' /etc/sudoers
	adduser -D -s /bin/sh "$name"
	IFS= read -r password
	test -n "$password"
	printf '%s:%s\n' "$name" "$password" | chpasswd
	unset password
	printf '%s ALL=(ALL) ALL\n' "$name" >/etc/sudoers.d/.certlease-breakglass.new
	visudo -cf /etc/sudoers.d/.certlease-breakglass.new
	chmod 0440 /etc/sudoers.d/.certlease-breakglass.new
	mv /etc/sudoers.d/.certlease-breakglass.new /etc/sudoers.d/certlease-breakglass
	;;
arch)
	name=certlease-breakglass
	test -x /bin/bash
	command -v sudo >/dev/null 2>&1
	grep -Eq '^[@#]includedir /etc/sudoers.d[[:space:]]*$' /etc/sudoers
	useradd --create-home --shell /bin/bash "$name"
	IFS= read -r password
	test -n "$password"
	printf '%s:%s\n' "$name" "$password" | chpasswd
	unset password
	printf '%s ALL=(ALL) ALL\n' "$name" >/etc/sudoers.d/.certlease-breakglass.new
	visudo -cf /etc/sudoers.d/.certlease-breakglass.new
	chmod 0440 /etc/sudoers.d/.certlease-breakglass.new
	mv /etc/sudoers.d/.certlease-breakglass.new /etc/sudoers.d/certlease-breakglass
	;;
*)
	echo "breakglass-account.sh: unknown family $1 (debian, rhel, alpine or arch)" >&2
	exit 2
	;;
esac

# For the log: the account's passwd line, the class of its shadow field
# (never the field itself) and the sudoers drop-in.
grep "^$name:" /etc/passwd
awk -F: -v n="$name" '$1 == n {
	c = "hash"
	if ($2 == "") c = "empty"
	else if ($2 == "*") c = "star"
	else if (substr($2, 1, 1) == "!") c = "locked"
	print n ": shadow field class " c
}' /etc/shadow
cat /etc/sudoers.d/certlease-breakglass
