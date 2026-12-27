set -eu
ssh-keygen -q -t ed25519 -N '' -f /run/lab_host
exec /usr/sbin/sshd -D -e -h /run/lab_host -o PasswordAuthentication=no -o AllowUsers=inventory -o DisableForwarding=yes -o PermitRootLogin=no
