# Security model

Kernel extensions execute with kernel privileges. A bug in firmware parsing, DMA setup, packet handling, or ABI dispatch can compromise or crash the host.

The source is provided for development and testing. Build artifacts are unsigned unless the operator signs them. Loading a kernel extension modifies the trust and boot surface of the machine.

Contributors should treat every byte received from device firmware, network stations, and user clients as untrusted. Prefer bounded parsing, checked arithmetic, explicit ownership, and fail-closed behavior.
