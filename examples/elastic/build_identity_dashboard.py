#!/usr/bin/env python3
"""Writes entra_identity_dashboard.ndjson: a Kibana saved-objects file with an identity overview (users, MFA, admins, Conditional Access,
licences, service principals) built from the raw data in entra-raw, plus a small summary of the Entra ID assessment from entra-sca.

    python examples/elastic/build_identity_dashboard.py [--sca-index entra-sca] [--raw-index entra-raw] [--output FILE]

Import it in Kibana: Stack Management > Saved Objects > Import (Kibana 8.9 or newer).
The raw documents keep the pulled object in one "flattened" field (raw), so the data view defines runtime fields (x_*) that read the
values from the document source. They are slower than indexed fields, which is fine for one run of a few thousand documents.
Pick one run in the Run control, otherwise counts add up over all runs in the time range.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import build_kibana_dashboard as b

SCA_VIEW = b.SCA_VIEW
ID_VIEW = "entra-identity-raw-data-view"
GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10"   # role template id of Global Administrator

# runtime field name -> (type, path inside the raw object)
RUNTIME = {
    "x_user_type": ("keyword", ["userType"]),
    "x_account_enabled": ("keyword", ["accountEnabled"]),
    "x_synced": ("keyword", ["onPremisesSyncEnabled"]),
    "x_upn": ("keyword", ["userPrincipalName"]),
    "x_mfa_registered": ("keyword", ["isMfaRegistered"]),
    "x_passwordless": ("keyword", ["isPasswordlessCapable"]),
    "x_is_admin": ("keyword", ["isAdmin"]),
    "x_ca_state": ("keyword", ["state"]),
    "x_sp_type": ("keyword", ["servicePrincipalType"]),
    "x_sku": ("keyword", ["skuPartNumber"]),
    "x_sku_used": ("long", ["consumedUnits"]),
    "x_sku_total": ("long", ["prepaidUnits", "enabled"]),
    "x_role_id": ("keyword", ["roleDefinitionId"]),
    "x_principal_id": ("keyword", ["principalId"]),
    "x_principal_type": ("keyword", ["principal", "@odata.type"]),
    "x_principal_name": ("keyword", ["principal", "userPrincipalName"]),
}


def runtime_map() -> dict:
    out = {}
    for name, (kind, path) in RUNTIME.items():
        def acc(parts):
            return "r" + "".join(f"['{p}']" if "@" in p else f".{p}" for p in parts)
        guard = " && ".join(["r != null"] + [acc(path[:i + 1]) + " != null" for i in range(len(path))])
        value = acc(path)
        emit = f"emit(((Number) {value}).longValue())" if kind == "long" else f"emit(String.valueOf({value}))"
        out[name] = {"type": kind, "script": {"source": f"def r = params._source.raw; if ({guard}) {{ {emit}; }}"}}
    return out


def identity_view(raw_index: str) -> dict:
    return {"id": ID_VIEW, "type": "index-pattern", "references": [], "managed": False, "coreMigrationVersion": "8.8.0", "typeMigrationVersion": "8.0.0",
            "attributes": {"title": raw_index, "name": raw_index + " (identity)", "timeFieldName": "@timestamp",
                           "runtimeFieldMap": json.dumps(runtime_map())}}


def metric(oid, title, view, query, color=None):
    vis = {"layerId": "layer1", "layerType": "data", "metricAccessor": "m"}
    if color:
        vis["color"] = color
    return b.lens(oid, title, view, query, {"m": b.count(title)}, "lnsMetric", vis)


def sub(dataset: str, extra: str = "") -> str:
    return f'dataset:"{dataset}"' + (f" and {extra}" if extra else "")


def build(sca_index: str, raw_index: str) -> list[dict]:
    ent = 'area:"Entra ID" and doc_type:"check_result"'
    failed = ent + ' and status:"Failed"'
    objs = [b.data_view(SCA_VIEW, sca_index), identity_view(raw_index)]
    D = b.donut
    panels = [
        # assessment summary
        (metric("idn-checks", "Entra ID checks", SCA_VIEW, ent), 0, 0, 6, 8),
        (metric("idn-passed", "Passed", SCA_VIEW, ent + ' and status:"Passed"', "#54B399"), 6, 0, 6, 8),
        (metric("idn-failed", "Failed", SCA_VIEW, failed, "#E7664C"), 12, 0, 6, 8),
        (metric("idn-crit", "Critical or high failed", SCA_VIEW, failed + " and severity:(Critical or High)", "#CC5642"), 18, 0, 6, 8),
        (b.bar("idn-sev", "Failed Entra ID checks by severity", failed, "severity"), 24, 0, 12, 8),
        (D("idn-status", "Entra ID check results", SCA_VIEW, ent, "status"), 36, 0, 12, 8),
        # directory size
        (metric("idn-users", "Users", ID_VIEW, sub("Users")), 0, 8, 8, 7),
        (metric("idn-guests", "Guest users", ID_VIEW, sub("Users", 'x_user_type:"Guest"')), 8, 8, 8, 7),
        (metric("idn-groups", "Groups", ID_VIEW, sub("Groups")), 16, 8, 8, 7),
        (metric("idn-apps", "App registrations", ID_VIEW, sub("Applications")), 24, 8, 8, 7),
        (metric("idn-sps", "Service principals", ID_VIEW, sub("ServicePrincipals")), 32, 8, 8, 7),
        (metric("idn-ca", "Conditional Access policies", ID_VIEW, sub("CA_Policies")), 40, 8, 8, 7),
        # users and authentication
        (D("idn-utype", "User type", ID_VIEW, sub("Users"), "x_user_type"), 0, 15, 12, 14),
        (D("idn-enabled", "Account enabled", ID_VIEW, sub("Users"), "x_account_enabled"), 12, 15, 12, 14),
        (D("idn-mfa", "MFA registered", ID_VIEW, sub("MfaRegistration"), "x_mfa_registered"), 24, 15, 12, 14),
        (D("idn-pwless", "Passwordless capable", ID_VIEW, sub("MfaRegistration"), "x_passwordless"), 36, 15, 12, 14),
        # policies, licences, workloads
        (D("idn-castate", "Conditional Access policy state", ID_VIEW, sub("CA_Policies"), "x_ca_state"), 0, 29, 12, 14),
        (b.bar("idn-sptype", "Service principals by type", sub("ServicePrincipals"), "x_sp_type", horizontal=True, view=ID_VIEW), 12, 29, 12, 14),
        (b.table("idn-sku", "Licences", ID_VIEW, sub("SubscribedSkus"),
                 {"k": b.terms("x_sku", "Licence", 50, order_by=None, direction="asc"), "u": b.maxcol("x_sku_used", "Assigned"), "t": b.maxcol("x_sku_total", "Purchased")}),
         24, 29, 24, 14),
        # who needs attention
        (b.table("idn-nomfa", "Administrators without MFA registered", ID_VIEW, sub("MfaRegistration", 'x_is_admin:"true" and x_mfa_registered:"false"'),
                 {"u": b.terms("x_upn", "User", 100, order_by=None, direction="asc"), "t": b.terms("x_user_type", "Type", 1, order_by="n"), "n": b.count("Records")}),
         0, 43, 24, 14),
        (b.table("idn-nomfa-all", "Users without MFA registered", ID_VIEW, sub("MfaRegistration", 'x_mfa_registered:"false"'),
                 {"u": b.terms("x_upn", "User", 200, order_by=None, direction="asc"), "t": b.terms("x_user_type", "Type", 1, order_by="n"), "n": b.count("Records")}),
         24, 43, 24, 14),
    ]
    ga = sub("RoleAssignments", f'x_role_id:"{GLOBAL_ADMIN}" and x_principal_type:"#microsoft.graph.user"')
    ga_cols = {"m": {"label": "Global administrators", "dataType": "number", "operationType": "unique_count", "isBucketed": False, "scale": "ratio",
                     "sourceField": "x_principal_id", "params": {"emptyAsNull": True}}}
    panels += [
        (b.lens("idn-ga", "Global administrators", ID_VIEW, ga, ga_cols, "lnsMetric",
                {"layerId": "layer1", "layerType": "data", "metricAccessor": "m", "color": "#CC5642"}), 0, 57, 12, 10),
        (b.table("idn-ga-list", "Global administrators (active assignments)", ID_VIEW, ga,
                 {"u": b.terms("x_principal_name", "User", 100, order_by=None, direction="asc"), "n": b.count("Assignments")}), 12, 57, 36, 10),
    ]
    return b.assemble(objs, panels, "entra-identity-dashboard", "Entra ID: identity overview",
                      "Users, authentication, Conditional Access, licences and applications from entra-raw, with a short Entra ID assessment summary from entra-sca. Illustrative.", ID_VIEW)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sca-index", default="entra-sca")
    ap.add_argument("--raw-index", default="entra-raw")
    ap.add_argument("--output", default=str(Path(__file__).with_name("entra_identity_dashboard.ndjson")))
    a = ap.parse_args()
    objs = build(a.sca_index, a.raw_index)
    Path(a.output).write_text("\n".join(json.dumps(o, ensure_ascii=False) for o in objs) + "\n", encoding="utf-8")
    print(f"Wrote {a.output} ({len(objs)} saved objects)")


if __name__ == "__main__":
    main()
