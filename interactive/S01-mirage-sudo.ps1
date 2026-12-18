# INTERACTIVE - run directly (not through run.ps1):   .\interactive\S01-mirage-sudo.ps1
# Gives user abot passwordless sudo on mirage so the blocks can run unattended.
# You type the mirage sudo password ONCE at the prompt. Claude never sees it.
# Could break: nothing normal; a bad sudoers file is checked with visudo and removed if invalid.
# UNDO (also part of final cleanup):  ssh abot@10.99.0.10 "sudo rm /etc/sudoers.d/90-p25-temp"
$ssh = Join-Path $env:USERPROFILE '.ssh'
$opt = @('-i',(Join-Path $ssh 'id_ed25519_mirage'),'-o','IdentitiesOnly=yes','-o',('UserKnownHostsFile=' + (Join-Path $ssh 'known_hosts_p25')))
$cmd = "f=/etc/sudoers.d/90-p25-temp; echo 'abot ALL=(ALL) NOPASSWD:ALL' | sudo tee `$f >/dev/null && sudo chmod 440 `$f && sudo visudo -cf `$f && echo SUDO_OK || { sudo rm -f `$f; echo SUDO_FAILED; }"
& ssh -tt @opt abot@10.99.0.10 $cmd
"--- verify"
& ssh @opt -o BatchMode=yes abot@10.99.0.10 'sudo -n true && echo PASS: passwordless sudo works || echo FAIL: still needs password'
