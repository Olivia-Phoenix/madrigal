# Madrigal

XMPP c2s server skeleton (`madrigald`) built on `XmppConnection`, `xmpp-auth`,
`xmpp-platform` and `xmpp-i18n`.

This repository is under construction; full documentation is pending.

## Build

Requires sibling checkouts of `XmppConnection`, `xmpp-auth`, `xmpp-platform`,
`xmpp-i18n`, `xmpp-sqlite`, `xmpp-crypto`, `op_hashtable`, `StanzaParser` and
`StanzaGenerator` next to this repository.

From the repository root:

```
cmake --preset linux-debug && cmake --build --preset linux-debug && ctest --preset linux-debug --output-on-failure
```

Linux presets: `linux-debug`, `linux-release`, `linux-asan`, `linux-tsan`.
Windows preset: `win-debug`.
