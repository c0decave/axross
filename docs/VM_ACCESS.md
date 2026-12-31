# Virtual machines: open their files and a shell

axross lists the virtual machines that are **running** and opens one as a normal
file pane or a terminal. It works with VirtualBox, VMware Workstation / Fusion,
QEMU/KVM (libvirt) and Hyper-V. It never starts, stops or pauses a VM.

## Using it

1. Open **File > Virtual Machines…**. axross lists the running VMs of this
   computer and of every host you have an SSH session open to: hypervisor,
   guest system, address, state and whether the guest tools run. *Refresh* looks
   again; the search runs in the background and has *Cancel*.
2. Pick a VM. For VirtualBox, VMware and Hyper-V type the user name of the
   **guest** (and its password, or leave it empty to use SSH keys). QEMU/KVM
   needs no login for the guest channel. *Remember for this VM* keeps the
   password in the system keyring.
3. **Files** opens a file pane, **Shell** a terminal pane. A note under the
   pane's header says how axross got in, for example "via SSH to 10.0.2.15
   through temporary port forward 127.0.0.1:52214", and lists what it changed.
4. Close the pane or the terminal to undo those changes.

No bookmark is made of a place in a VM, and saved sessions and workspaces leave
VM panes out: the connection is temporary.

## How axross gets in

axross tries these in order and stops at the first that works. The steps run
without asking; each one is shown in the dialog's log, in the Log panel and in
the pane's note.

1. **Direct network.** The guest's address comes from the hypervisor. If SSH
   answers, axross uses SFTP; existing keys and the SSH agent are tried first.
   For a Windows guest, SMB (`C$`) and WinRM are tried too.
2. **Temporary port forward** (VirtualBox NAT, libvirt user networking), on
   127.0.0.1 only.
3. **Temporary shared folder** (VirtualBox, VMware), only together with the
   guest channel: it carries files of 256 KiB and more.
4. **Start `sshd` in the guest** if it is installed and certainly not running
   (`systemctl`, `service`, `systemsetup` on macOS, `Start-Service` on Windows;
   as root or with `sudo -n`). Then steps 1 and 2 are tried again.
5. **Guest channel only**: files and a simple shell go through the hypervisor's
   own tools. It is slow, the shell is line mode (no terminal programs, a
   running command cannot be stopped), and a file is copied through a private
   temporary file of at most 512 MiB.

(The dialog's log numbers the guest channel as step 6.)

## What is changed, and how it is undone

A port forward, a shared folder, a started `sshd` and private temporary folders
are removed when you close the pane or terminal. While transfers run or edits
are unsaved, closing a guest-channel pane asks first and the connection stays
until they are done. When you quit axross this happens in the background; if it
takes a moment, a small window says so and offers **Quit now**.

Every change is written to a private journal first
(`vm-access/journal.json` in the state folder). If axross was killed, or you
chose *Quit now*, the next start removes port forwards, shared folders and
temporary folders and says so. A started `sshd` is not stopped then, because the
guest login is not kept: you are told. An undo that fails is tried again at the
next starts, five times at most.

## Paranoid security mode

In paranoid mode (*Edit > Settings > Security*; off unless you turn it on):

- another computer is asked for its VMs only after you click *Look on …* for it,
  each time the window is opened;
- nothing is changed on a VM or its host: no port forward, no shared folder, no
  starting of `sshd`, no command through the guest channel, no snapshot. A
  write to a VM with the safety snapshot ticked is refused;
- only the direct network way (step 1) opens a VM;
- `--vm-run` is refused;
- changes made earlier are still taken back.

A guest-channel file pane that was already open before you switched the mode on
keeps working until you close it; its shell runs no more commands.

## Safety snapshot

*Take a snapshot of this VM before the first write* (off by default, per VM).
The first change of a session takes a snapshot named `axross-<date>`; if that
fails, nothing is written. For a network **Shell** it is taken when the shell
opens; a terminal you open later from a file pane takes none. axross never
deletes a snapshot.

## Credentials

A guest password is never written to a log or a crash dump and is not reachable
from scripts or the MCP server. *Remember for this VM* keeps it in the system
keyring, for VMs of this computer only; *Forget password* removes it. The user
name and the snapshot setting are in `vm-access.json` in the config folder.

| Hypervisor | The guest needs | How the password reaches the tool |
|---|---|---|
| VirtualBox | Guest Additions running | a file only you can read (`--passwordfile`), deleted after the call |
| VMware | VMware Tools / open-vm-tools running | **on the command line** (`vmrun -gp`, there is no other way): other users of this computer can see it in the process list while a call runs |
| QEMU/KVM | `qemu-guest-agent` running | no password at all: the agent has the rights of the system service; the login is for SSH only |
| Hyper-V | a Windows guest, a Windows host, Hyper-V Administrator rights, the *Guest Service Interface* | standard input of `powershell.exe` |

The SSH host key of a VM is remembered for that VM, not for the forwarded port,
so you are asked once.

## VMs on another computer

VMs found through an SSH session are listed, and are opened only over the
network from this computer, and only at a **public** address: a private address
reported there may be a different machine from here. Otherwise the dialog offers
**Connect with SSH…**, the Connection Manager filled in with the address (use
that computer as jump host if needed). No password is remembered for such a VM.

## Command line

```
axross --vms                       # list (--vm-format json)
axross --vms --on NAME             # also on the host of the saved SSH connection NAME
axross --vm-connect virtualbox:NAME --vm-files /home/me
axross --vm-connect virtualbox:NAME --vm-run "uname -a"
```

Every change is undone when the command ends; the exit status is 1 when the
command in the guest failed. A password is asked on the terminal, never taken
from the command line.

## Limits

- Tried against recorded tool output of VirtualBox 7.0 / 7.1, Workstation 17 /
  Fusion 13 and libvirt 9 - 11, not yet against real hypervisors. The Hyper-V
  PowerShell scripts have not been run against a real Hyper-V host; its VMs are
  taken to be Windows.
- BSD guests are reached over the network only.
- VMware: no port forward; no shared folder while you have shared folders off.
