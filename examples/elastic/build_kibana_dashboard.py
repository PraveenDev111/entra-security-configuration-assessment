#!/usr/bin/env python3
"""Writes entra_sca_dashboard.ndjson: a Kibana saved-objects file (two data views, Lens panels, one dashboard) for the
entra-sca and entra-raw indices that push_to_elastic.py fills.

    python examples/elastic/build_kibana_dashboard.py [--sca-index entra-sca] [--raw-index entra-raw] [--output FILE]

Import it in Kibana: Stack Management > Saved Objects > Import. Needs Kibana 8.9 or newer (Lens "formBased" panels).
The dashboard has two controls at the top: company and run. Pick one run, otherwise counts add up over all runs in the time range.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

SCA_VIEW = "entra-sca-data-view"
RAW_VIEW = "entra-raw-data-view"
LENS_MIG = {"coreMigrationVersion": "8.8.0", "typeMigrationVersion": "8.9.0"}
FLAGS = {"x": True, "yLeft": True, "yRight": True}


def count(label="Count"):
    return {"label": label, "dataType": "number", "operationType": "count", "isBucketed": False, "scale": "ratio",
            "sourceField": "___records___", "params": {"emptyAsNull": True}}


def maxcol(field, label):
    return {"label": label, "dataType": "number", "operationType": "max", "isBucketed": False, "scale": "ratio",
            "sourceField": field, "params": {"emptyAsNull": True}}


def terms(field, label, size=10, order_by="m", direction="desc"):
    order = {"type": "column", "columnId": order_by} if order_by else {"type": "alphabetical", "fallback": True}
    return {"label": label, "dataType": "string", "operationType": "terms", "scale": "ordinal", "sourceField": field, "isBucketed": True,
            "params": {"size": size, "orderBy": order, "orderDirection": direction, "otherBucket": False, "missingBucket": False,
                       "parentFormat": {"id": "terms"}}}


def lens(oid, title, view, query, columns, vis_type, vis_state):
    layer = "layer1"
    state = {"visualization": vis_state, "query": {"query": query, "language": "kuery"}, "filters": [],
             "datasourceStates": {"formBased": {"layers": {layer: {"columns": columns, "columnOrder": list(columns), "incompleteColumns": {}, "sampling": 1}}}},
             "internalReferences": [], "adHocDataViews": {}}
    return {"id": oid, "type": "lens",
            "attributes": {"title": title, "description": "", "visualizationType": vis_type, "state": state},
            "references": [{"type": "index-pattern", "id": view, "name": "indexpattern-datasource-layer-" + layer}],
            "managed": False, **LENS_MIG}


def metric(oid, title, query, color=None):
    vis = {"layerId": "layer1", "layerType": "data", "metricAccessor": "m"}
    if color:
        vis["color"] = color
    return lens(oid, title, SCA_VIEW, query, {"m": count(title)}, "lnsMetric", vis)


def donut(oid, title, view, query, field):
    vis = {"shape": "donut", "layers": [{"layerId": "layer1", "layerType": "data", "primaryGroups": ["g"], "metrics": ["m"],
                                           "numberDisplay": "value", "categoryDisplay": "default", "legendDisplay": "default", "nestedLegend": False}]}
    return lens(oid, title, view, query, {"g": terms(field, field, 12), "m": count()}, "lnsPie", vis)


def bar(oid, title, query, x_field, split_field=None, horizontal=False, size=15, view=SCA_VIEW, y_col=None):
    cols = {"x": terms(x_field, x_field, size, order_by="m"), "m": y_col or count()}
    layer = {"layerId": "layer1", "accessors": ["m"], "position": "top", "seriesType": "bar_horizontal_stacked" if horizontal else "bar_stacked",
             "showGridlines": False, "layerType": "data", "xAccessor": "x"}
    if split_field:
        cols["s"] = terms(split_field, split_field, 8, order_by="m")
        layer["splitAccessor"] = "s"
    cols["m"] = cols.pop("m")   # Lens wants the bucket columns before the metric in columnOrder
    vis = {"legend": {"isVisible": True, "position": "right"}, "valueLabels": "hide", "fittingFunction": "None",
           "axisTitlesVisibilitySettings": FLAGS, "tickLabelsVisibilitySettings": FLAGS, "labelsOrientation": {"x": 0, "yLeft": 0, "yRight": 0},
           "gridlinesVisibilitySettings": FLAGS, "preferredSeriesType": layer["seriesType"], "layers": [layer]}
    return lens(oid, title, view, query, cols, "lnsXY", vis)


def table(oid, title, view, query, columns):
    vis = {"layerId": "layer1", "layerType": "data", "columns": [{"columnId": c, "isTransposed": False} for c in columns],
           "paging": {"size": 15, "enabled": True}}
    return lens(oid, title, view, query, columns, "lnsDatatable", vis)


def data_view(oid, index):
    return {"id": oid, "type": "index-pattern", "attributes": {"title": index, "name": index, "timeFieldName": "@timestamp"},
            "references": [], "managed": False, "coreMigrationVersion": "8.8.0", "typeMigrationVersion": "8.0.0"}


def build(sca_index: str, raw_index: str) -> list[dict]:
    res = 'doc_type:"check_result"'
    failed = res + ' and status:"Failed"'
    objs = [data_view(SCA_VIEW, sca_index), data_view(RAW_VIEW, raw_index)]
    panels = [  # (object, x, y, w, h)
        (metric("sca-total", "Checks", res), 0, 0, 12, 8),
        (metric("sca-passed", "Passed", res + ' and status:"Passed"', "#54B399"), 12, 0, 12, 8),
        (metric("sca-failed", "Failed", failed, "#E7664C"), 24, 0, 12, 8),
        (metric("sca-skipped", "Skipped / not assessable", res + ' and status:"Skipped"', "#98A2B3"), 36, 0, 12, 8),
        (donut("sca-status", "Result status", SCA_VIEW, res, "status"), 0, 8, 16, 14),
        (bar("sca-sev", "Failed checks by severity", failed, "severity"), 16, 8, 16, 14),
        (bar("sca-fw", "Failed checks by framework", failed, "framework", horizontal=True), 32, 8, 16, 14),
        (bar("sca-area", "Results by area", res, "area", "status", horizontal=True, size=10), 0, 22, 24, 16),
        (table("sca-score", "Score by area", SCA_VIEW, 'doc_type:"area_summary"',
               {"a": terms("area", "Area", 20, order_by=None, direction="asc"), "t": maxcol("count_total", "Checks"), "p": maxcol("count_pass", "Pass"),
                "f": maxcol("count_fail", "Fail"), "s": maxcol("score", "Score")}), 24, 22, 24, 16),
        (table("sca-top", "Failed checks", SCA_VIEW, failed,
               {"r": terms("rule_id", "Rule", 200, order_by=None, direction="asc"), "t": terms("title.keyword", "Title", 1, order_by="n"),
                "v": terms("severity", "Severity", 1, order_by="n"), "a": terms("area", "Area", 1, order_by="n"), "n": maxcol("affected_count", "Affected")}), 0, 38, 48, 20),
        (donut("raw-status", "Data collection status", RAW_VIEW, 'doc_type:"collection_log"', "status"), 0, 58, 16, 14),
        (table("raw-errors", "Data sets with errors", RAW_VIEW, 'doc_type:"collection_log" and error:*',
               {"d": terms("dataset", "Data set", 100, order_by=None, direction="asc"), "s": terms("status", "Status", 1, order_by="n"),
                "e": terms("endpoint", "Endpoint", 1, order_by="n"), "n": count("Runs")}), 16, 58, 32, 14),
    ]
    return assemble(objs, panels, "entra-sca-dashboard", "Microsoft 365 / Entra security configuration assessment",
                    "Check results and data collection status from the entra-sca and entra-raw indices. Illustrative.", SCA_VIEW)


def assemble(objs, panels, dash_id, title, description, control_view):
    """Adds the panels and a dashboard (with company and run controls) to objs."""
    refs, panel_json = [], []
    for i, (obj, x, y, w, h) in enumerate(panels, 1):
        objs.append(obj)
        pid = f"p{i}"
        refs.append({"name": f"panel_{pid}", "type": "lens", "id": obj["id"]})
        panel_json.append({"version": "8.11.0", "type": "lens", "gridData": {"x": x, "y": y, "w": w, "h": h, "i": pid}, "panelIndex": pid,
                           "embeddableConfig": {"enhancements": {}}, "panelRefName": f"panel_{pid}"})
    controls = {
        "company": {"type": "optionsListControl", "order": 0, "width": "medium", "grow": False,
                    "explicitInput": {"id": "company", "fieldName": "company_name", "title": "Company", "dataViewId": control_view, "selectedOptions": []}},
        "run": {"type": "optionsListControl", "order": 1, "width": "large", "grow": True,
                "explicitInput": {"id": "run", "fieldName": "run_id", "title": "Run (pick one)", "dataViewId": control_view, "singleSelect": True, "selectedOptions": []}},
    }
    dashboard = {"id": dash_id, "type": "dashboard", "managed": False, "coreMigrationVersion": "8.8.0", "typeMigrationVersion": "8.9.0",
                 "attributes": {"title": title,
                                "description": description,
                                "hits": 0, "timeRestore": True, "timeFrom": "now-30d", "timeTo": "now",
                                "refreshInterval": {"pause": True, "value": 0},
                                "optionsJSON": json.dumps({"useMargins": True, "syncColors": False, "syncCursor": True, "syncTooltips": False, "hidePanelTitles": False}),
                                "panelsJSON": json.dumps(panel_json),
                                "controlGroupInput": {"chainingSystem": "HIERARCHICAL", "controlStyle": "oneLine", "ignoreParentSettingsJSON":
                                                      json.dumps({"ignoreFilters": False, "ignoreQuery": False, "ignoreTimerange": False, "ignoreValidations": False}),
                                                      "panelsJSON": json.dumps(controls)},
                                "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}},
                 "references": refs + [{"name": "controlGroup_company:optionsListDataView", "type": "index-pattern", "id": control_view},
                                       {"name": "controlGroup_run:optionsListDataView", "type": "index-pattern", "id": control_view}]}
    objs.append(dashboard)
    return objs


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sca-index", default="entra-sca")
    ap.add_argument("--raw-index", default="entra-raw")
    ap.add_argument("--output", default=str(Path(__file__).with_name("entra_sca_dashboard.ndjson")))
    a = ap.parse_args()
    objs = build(a.sca_index, a.raw_index)
    Path(a.output).write_text("\n".join(json.dumps(o, ensure_ascii=False) for o in objs) + "\n", encoding="utf-8")
    print(f"Wrote {a.output} ({len(objs)} saved objects)")


if __name__ == "__main__":
    main()
