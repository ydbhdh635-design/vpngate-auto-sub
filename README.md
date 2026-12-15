# VPNGate auto subscription

Auto-updating Mihomo (Clash Meta) subscription built from the public
[VPNGate](https://www.vpngate.net/) volunteer OpenVPN relays.
A GitHub Actions job refreshes the node list every 3 hours; only TCP/tun
relays that accept a connection at build time are kept.

## Subscription link

```
https://raw.githubusercontent.com/ydbhdh635-design/vpngate-auto-sub/main/vpngate.yaml
```

Import that URL in a Mihomo-based client and set the subscription
auto-update interval to 3 hours or less. The address never changes;
the nodes behind it do.

`vpngate-provider.yaml` holds the same nodes as a proxies-only file for
use as a `proxy-providers` source in an existing config.

## Requirements and limits

- The client core must support OpenVPN outbounds (Mihomo v1.19.25+,
  newer is better). Older cores show every node as failed.
- These are public volunteer relays: crowded, unstable, and able to see
  connection metadata. Do not use them for sensitive accounts.
- OpenVPN handshakes are easy to fingerprint and may be blocked on some
  networks; a node being listed here only means it was up at build time.
- This repository is public, so anyone with the link can use the same nodes.

Node data comes from the VPNGate academic project (University of Tsukuba).
