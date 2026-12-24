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
# reads /etc/sudoers.d, reads the password from one line of standard input
# (with echo off when that is a terminal) and stops if it is empty,
# creates certlease-breakglass with a home and a login shell, sets its
# password with chpasswd (never on a command line), and installs the
# sudoers drop-in "certlease-breakglass ALL=(ALL) ALL" only after
# visudo -cf accepts it. Every step that can fail ends in "|| exit 1" or
# an && chain, so an arm stops at its first failure even without set -e;
# the runbook runs a block with "sh -eu", as this script runs under
# set -eu. POSIX sh: Alpine has no bash.
set -eu

if [ "$#" -ne 1 ]; then
	echo "usage: $0 debian|rhel|alpine|arch (the password on standard input)" >&2
	exit 2
fi
case "$1" in
debian)
	name=certlease-breakglass
	test -x /bin/bash || exit 1
	command -v sudo >/dev/null 2>&1 || exit 1
	grep -Eq '^[@#]includedir /etc/sudoers.d[[:space:]]*$' /etc/sudoers || exit 1
	if [ -t 0 ]; then printf 'Password for %s: ' "$name" >&2; stty -echo; fi
	IFS= read -r password || :
	if [ -t 0 ]; then stty echo; echo >&2; fi
	test -n "$password" || exit 1
	useradd --create-home --shell /bin/bash "$name" || exit 1
	printf '%s:%s\n' "$name" "$password" | chpasswd || exit 1
	unset password
	printf '%s ALL=(ALL) ALL\n' "$name" >/etc/sudoers.d/.certlease-breakglass.new || exit 1
	visudo -cf /etc/sudoers.d/.certlease-breakglass.new && chmod 0440 /etc/sudoers.d/.certlease-breakglass.new && mv /etc/sudoers.d/.certlease-breakglass.new /etc/sudoers.d/certlease-breakglass || exit 1
	;;
rhel)
	name=certlease-breakglass
	test -x /bin/bash || exit 1
	command -v sudo >/dev/null 2>&1 || exit 1
	grep -Eq '^[@#]includedir /etc/sudoers.d[[:space:]]*$' /etc/sudoers || exit 1
	if [ -t 0 ]; then printf 'Password for %s: ' "$name" >&2; stty -echo; fi
	IFS= read -r password || :
	if [ -t 0 ]; then stty echo; echo >&2; fi
	test -n "$password" || exit 1
	useradd --create-home --shell /bin/bash "$name" || exit 1
	printf '%s:%s\n' "$name" "$password" | chpasswd || exit 1
	unset password
	printf '%s ALL=(ALL) ALL\n' "$name" >/etc/sudoers.d/.certlease-breakglass.new || exit 1
	visudo -cf /etc/sudoers.d/.certlease-breakglass.new && chmod 0440 /etc/sudoers.d/.certlease-breakglass.new && mv /etc/sudoers.d/.certlease-breakglass.new /etc/sudoers.d/certlease-breakglass || exit 1
	;;
alpine)
	name=certlease-breakglass
	test -x /bin/sh || exit 1
	command -v sudo >/dev/null 2>&1 || exit 1
	grep -Eq '^[@#]includedir /etc/sudoers.d[[:space:]]*$' /etc/sudoers || exit 1
	if [ -t 0 ]; then printf 'Password for %s: ' "$name" >&2; stty -echo; fi
	IFS= read -r password || :
	if [ -t 0 ]; then stty echo; echo >&2; fi
	test -n "$password" || exit 1
	adduser -D -s /bin/sh "$name" || exit 1
	printf '%s:%s\n' "$name" "$password" | chpasswd || exit 1
	unset password
	printf '%s ALL=(ALL) ALL\n' "$name" >/etc/sudoers.d/.certlease-breakglass.new || exit 1
	visudo -cf /etc/sudoers.d/.certlease-breakglass.new && chmod 0440 /etc/sudoers.d/.certlease-breakglass.new && mv /etc/sudoers.d/.certlease-breakglass.new /etc/sudoers.d/certlease-breakglass || exit 1
	;;
arch)
	name=certlease-breakglass
	test -x /bin/bash || exit 1
	command -v sudo >/dev/null 2>&1 || exit 1
	grep -Eq '^[@#]includedir /etc/sudoers.d[[:space:]]*$' /etc/sudoers || exit 1
	if [ -t 0 ]; then printf 'Password for %s: ' "$name" >&2; stty -echo; fi
	IFS= read -r password || :
	if [ -t 0 ]; then stty echo; echo >&2; fi
	test -n "$password" || exit 1
	useradd --create-home --shell /bin/bash "$name" || exit 1
	printf '%s:%s\n' "$name" "$password" | chpasswd || exit 1
	unset password
	printf '%s ALL=(ALL) ALL\n' "$name" >/etc/sudoers.d/.certlease-breakglass.new || exit 1
	visudo -cf /etc/sudoers.d/.certlease-breakglass.new && chmod 0440 /etc/sudoers.d/.certlease-breakglass.new && mv /etc/sudoers.d/.certlease-breakglass.new /etc/sudoers.d/certlease-breakglass || exit 1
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
