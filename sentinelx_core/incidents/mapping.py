"""Evidence-gated MITRE ATT&CK and NIST CSF 2.0 mapping.

A technique is attached to an incident only if the incident's OBSERVABLE flow evidence satisfies an explicit
predicate; a model label alone never produces a mapping. Families without a defensible predicate
(Botnet, Infiltration) are never mapped. Thresholds are heuristics and are exposed in DEFAULT_PARAMS."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Callable
import pandas as pd

AUTH_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 3389: "RDP"}
WEB_PORTS = {80, 443, 8080, 8443}
DEFAULT_PARAMS = {"scan_min_ports": 20, "scan_max_median_fwd_packets": 3, "bruteforce_min_flows": 20, "port_concentration": 0.8,
                  "dos_min_flows": 100, "dos_min_flows_per_min": 10}


@dataclass(frozen=True)
class Rule:
    technique_id: str
    name: str
    families: tuple
    predicate: Callable
    evidence: Callable


def _rules(p):
    conc = p["port_concentration"]
    return [
        Rule("T1046", "Network Service Discovery", ("Reconnaissance",),
             lambda r: r.n_dst_ports >= p["scan_min_ports"] and r.median_fwd_packets <= p["scan_max_median_fwd_packets"],
             lambda r: f"{int(r.n_dst_ports)} distinct destination ports probed with median {r.median_fwd_packets:g} forward packets per flow"),
        Rule("T1110", "Brute Force", ("Brute Force",),
             lambda r: r.top_dst_port in AUTH_PORTS and r.top_dst_port_share >= conc and r.n_flows >= p["bruteforce_min_flows"],
             lambda r: f"{int(r.n_flows)} flows, {r.top_dst_port_share:.0%} to authentication service port {int(r.top_dst_port)} ({AUTH_PORTS.get(int(r.top_dst_port), '?')})"),
        Rule("T1498", "Network Denial of Service", ("DDoS",),
             lambda r: getattr(r, "weighted_flows", r.n_flows) >= p["dos_min_flows"] and r.flows_per_min >= p["dos_min_flows_per_min"],
             lambda r: f"about {getattr(r, 'weighted_flows', r.n_flows):,.0f} flows at {r.flows_per_min:.1f} flows/min"),
        Rule("T1499", "Endpoint Denial of Service", ("DoS",),
             lambda r: getattr(r, "weighted_flows", r.n_flows) >= p["dos_min_flows"] and r.flows_per_min >= p["dos_min_flows_per_min"] and r.top_dst_port_share >= conc,
             lambda r: f"about {getattr(r, 'weighted_flows', r.n_flows):,.0f} flows at {r.flows_per_min:.1f} flows/min, {r.top_dst_port_share:.0%} to port {int(r.top_dst_port)}"),
        Rule("T1190", "Exploit Public-Facing Application", ("Web Attack", "Heartbleed"),
             lambda r: int(r.top_dst_port) in WEB_PORTS and r.top_dst_port_share >= conc,
             lambda r: f"{r.top_dst_port_share:.0%} of flows target web service port {int(r.top_dst_port)}"),
    ]


def map_incident(row, params=None) -> list[dict]:
    p = {**DEFAULT_PARAMS, **(params or {})}
    return [{"technique_id": r.technique_id, "technique": r.name, "evidence": r.evidence(row)}
            for r in _rules(p) if row.pred_family in r.families and r.predicate(row)]


def attack_mapping_table(incidents: pd.DataFrame, params=None) -> pd.DataFrame:
    rows = []
    for r in incidents.itertuples():
        m = map_incident(r, params)
        rows.append({"incident_id": r.incident_id, "mapped": bool(m), "techniques": "; ".join(f"{x['technique_id']} {x['technique']}" for x in m),
                     "evidence": "; ".join(x["evidence"] for x in m) or "no evidence-supported mapping"})
    return pd.DataFrame(rows)


# NIST CSF 2.0 outcomes that the SentinelX incident report supports (capability statements, not compliance claims).
CSF_OUTCOMES = pd.DataFrame([
    ("DE.CM-01", "Networks and network services are monitored to find potentially adverse events", "flow-level detection on network-flow records"),
    ("DE.AE-02", "Potentially adverse events are analyzed to better understand associated activities", "per-alert explanations and incident summaries"),
    ("DE.AE-03", "Information is correlated from multiple sources", "alerts are correlated into incidents (single source type: flow records)"),
    ("DE.AE-06", "Information on adverse events is provided to authorized staff and tools", "structured incident report export (JSON / Markdown)"),
    ("DE.AE-08", "Incidents are declared when adverse events meet the defined incident criteria", "incident criteria = alert threshold + session gap rule"),
], columns=["outcome_id", "outcome_wording", "how_sentinelx_supports_it"])
CSF_DISCLAIMER = ("These are supported-outcome statements for a flow-based detection component. They do not imply NIST CSF compliance, "
                  "certification, or complete control coverage.")
