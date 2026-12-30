// Guidance describes indicators. It never changes trust or network state.
const guidance = {
  unknown_device: ["A previously observed device still lacks approval. Private address rotation can cause this.",
    "Match the device to a lease and owner. Approve only verified devices and refer unexplained access to the network team."],
  new_device_burst: ["Many new addresses appeared together. Unexpected onboarding could indicate an unauthorized access point.",
    "Compare the arrivals with scheduled deployments and access logs. Escalate unexpected groups for containment."],
  arp_header_mismatch: ["Frame and ARP sender addresses disagree. Bridging can explain this, but the sender identity is uncertain.",
    "Check approved bridges and virtual adapters. Verify the binding in network records before trusting it."],
  gateway_mac_change: ["The gateway identity changed. Traffic could be redirected or interrupted.",
    "Verify failover with the network owner. Escalate unexpected changes immediately and restore the verified gateway binding."],
  ip_conflict: ["Two devices claim the same address. Connections may fail or reach the wrong host.",
    "Check DHCP leases and static assignments. Correct duplicate assignments or isolate the unverified device through approved controls."],
  mac_multi_ip: ["One device claims several addresses. This can disrupt routing or indicate an unapproved gateway.",
    "Check whether the device is an approved router or virtual host. Investigate and restrict unauthorized forwarding."],
  ip_mismatch: ["A trusted device appeared at an unexpected address.",
    "Verify its lease before editing the expected address."],
  rogue_dhcp: ["Unapproved network settings can redirect clients to an unintended gateway or resolver.",
    "Verify server ownership and affected leases. Have the network team restrict unauthorized DHCP and renew affected leases."],
  multiple_dhcp_servers: ["Competing servers may assign conflicting routes or name servers.",
    "Confirm approved failover partners. Configure the verified DHCP list and remove unauthorized service through the network team."],
  dns_unapproved_resolver: ["A resolver outside the approved list answered. This may bypass filtering or reflect a VPN configuration.",
    "Verify VPN and DHCP settings. Restore approved resolvers and update policy only after review."],
  dns_spoof: ["Replies share a client, port, transaction ID, name and query type. Different resolvers can legitimately return different CDN addresses.",
    "Check resolver logs and client settings at the alert time. Preserve both replies. Escalate unexplained responders or evidence of redirection."]
};
function explain(alert) {
  if (alert.type === "unknown_device" && alert.severity === "high") {
    return ["This is the first observation of an unapproved device. Its owner and access have not been verified.",
      "Check onboarding records, the lease and owner. If unauthorized, request isolation and review recent access."];
  }
  return guidance[alert.type] || ["The detector flagged unusual activity.", "Review the original evidence with the network owner."];
}
