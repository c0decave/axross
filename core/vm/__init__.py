"""VM access: find running virtual machines and open their files and a shell.

The design is in docs/VM_ACCESS.md. Modules:

* :mod:`core.vm.model`     - the VM record and the text clean-up every tool output goes through
* :mod:`core.vm.hostexec`  - run a hypervisor tool on this computer or through an SSH session
* :mod:`core.vm.discover`  - one probe per hypervisor
* :mod:`core.vm.journal`   - the undo journal (every change is written down before it is made)
* :mod:`core.vm.guestchannel*` - files and commands through the hypervisor (no network needed)
* :mod:`core.vm.backend`   - the file backend on a guest channel
* :mod:`core.vm.access`    - the ladder: network, port forward, shared folder, guest service, guest channel
"""
