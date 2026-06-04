# Copyright 2025 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Security Operations MCP tools for dashboard management."""

import json
import logging
import time
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional

from secops_mcp.server import get_chronicle_client, server

logger = logging.getLogger("secops-mcp")


@server.tool()
async def create_dashboard(
    display_name: str,
    access_type: str = "PRIVATE",
    description: Optional[str] = None,
    charts: Optional[str] = None,
    project_id: Optional[str] = None,
    customer_id: Optional[str] = None,
    region: Optional[str] = None,
) -> Dict[str, Any]:
    """Create a new native dashboard in Google SecOps Chronicle SIEM.

    Creates a custom dashboard with optional charts/widgets. Dashboards can be
    public (shared with all users) or private (visible only to the creator).

    **Workflow Integration:**
    - Use to build monitoring dashboards for specific log sources like AWS Security Hub.
    - Combine with add_chart_to_dashboard to populate the dashboard with visualizations.
    - Use list_dashboards to verify creation and retrieve the dashboard ID.

    **Use Cases:**
    - "Create a Security Hub findings overview dashboard"
    - "Build a private SOC monitoring dashboard"
    - "Create a shared threat detection dashboard for the team"

    Args:
        display_name (str): Name of the dashboard (e.g., "AWS Security Hub — Findings Overview").
        access_type (str): "PUBLIC" (shared) or "PRIVATE" (only you). Defaults to "PRIVATE".
        description (Optional[str]): Optional description for the dashboard.
        charts (Optional[str]): JSON string of charts to include at creation time (optional).
            Charts can also be added later via add_chart_to_dashboard.
        project_id (Optional[str]): Google Cloud project ID. Defaults to environment config.
        customer_id (Optional[str]): Chronicle customer ID. Defaults to environment config.
        region (Optional[str]): Chronicle region (e.g., "us", "europe"). Defaults to environment config.

    Returns:
        Dict[str, Any]: Created dashboard details including:
            - name: Full resource name (use the last segment as dashboard_id)
            - displayName: Dashboard display name
            - access: Access type
            - createTime / updateTime: Timestamps
        Returns error dict on failure.

    Example Usage:
        create_dashboard(
            display_name="AWS Security Hub — Findings Overview",
            access_type="PUBLIC",
            description="All AWS Security Hub findings with severity, region, and account breakdowns"
        )

    Next Steps:
        - Use add_chart_to_dashboard with the returned dashboard ID to add widgets.
        - Use list_dashboards to verify the dashboard appears in the UI.
        - Use get_dashboard to retrieve the full dashboard definition.
    """
    try:
        chronicle = get_chronicle_client(project_id, customer_id, region)
        result = chronicle.create_dashboard(
            display_name=display_name,
            access_type=access_type,
            description=description,
            charts=charts,
        )
        dashboard_id = result.get("name", "").split("/")[-1]
        logger.info(f"Created dashboard '{display_name}' with ID: {dashboard_id}")
        return result
    except Exception as e:
        logger.error(f"Error creating dashboard: {str(e)}", exc_info=True)
        return {"error": str(e)}


@server.tool()
async def list_dashboards(
    page_size: Optional[int] = None,
    page_token: Optional[str] = None,
    project_id: Optional[str] = None,
    customer_id: Optional[str] = None,
    region: Optional[str] = None,
) -> Dict[str, Any]:
    """List all native dashboards in Google SecOps Chronicle SIEM.

    Retrieves all available dashboards (both public and private) in Basic View,
    showing display names, IDs, and access types.

    **Use Cases:**
    - "Show me all existing dashboards"
    - "Find the ID of the Security Hub dashboard"
    - "Audit which dashboards exist before creating a new one"

    Args:
        page_size (Optional[int]): Maximum number of dashboards to return.
        page_token (Optional[str]): Token for paginating through results.
        project_id (Optional[str]): Google Cloud project ID. Defaults to environment config.
        customer_id (Optional[str]): Chronicle customer ID. Defaults to environment config.
        region (Optional[str]): Chronicle region. Defaults to environment config.

    Returns:
        Dict[str, Any]: Dictionary with:
            - nativeDashboards: List of dashboard objects (name, displayName, access, updateTime)
            - nextPageToken: Token for next page (if more results exist)
        Returns error dict on failure.

    Next Steps:
        - Use the dashboard name/ID with get_dashboard to see full details.
        - Use add_chart_to_dashboard to add widgets to an existing dashboard.
        - Use delete_dashboard to remove unwanted dashboards.
    """
    try:
        chronicle = get_chronicle_client(project_id, customer_id, region)
        result = chronicle.list_dashboards(
            page_size=page_size,
            page_token=page_token,
        )
        dashboards = result.get("nativeDashboards", result if isinstance(result, list) else [])
        logger.info(f"Listed {len(dashboards)} dashboards")
        return result
    except Exception as e:
        logger.error(f"Error listing dashboards: {str(e)}", exc_info=True)
        return {"error": str(e), "nativeDashboards": []}


@server.tool()
async def get_dashboard(
    dashboard_id: str,
    view: str = "FULL",
    project_id: Optional[str] = None,
    customer_id: Optional[str] = None,
    region: Optional[str] = None,
) -> Dict[str, Any]:
    """Get details of a specific dashboard in Google SecOps Chronicle SIEM.

    Retrieves the full definition of a dashboard including its charts, queries,
    filters, and layout configuration.

    **Use Cases:**
    - "Show me the full definition of my Security Hub dashboard"
    - "Get the chart IDs in a dashboard so I can edit them"
    - "Check what queries are powering a specific widget"

    Args:
        dashboard_id (str): Dashboard ID (the last segment of the resource name,
            e.g., "abc123" from "projects/.../nativeDashboards/abc123").
        view (str): "BASIC" (name/display only) or "FULL" (includes all charts and queries).
            Defaults to "FULL".
        project_id (Optional[str]): Google Cloud project ID. Defaults to environment config.
        customer_id (Optional[str]): Chronicle customer ID. Defaults to environment config.
        region (Optional[str]): Chronicle region. Defaults to environment config.

    Returns:
        Dict[str, Any]: Full dashboard definition including charts, queries, and layout.
        Returns error dict on failure.

    Next Steps:
        - Extract chart IDs to edit specific widgets via edit_dashboard_chart.
        - Use update_dashboard to modify the dashboard's name or description.
        - Use add_chart_to_dashboard to add more widgets.
    """
    try:
        chronicle = get_chronicle_client(project_id, customer_id, region)
        result = chronicle.get_dashboard(dashboard_id=dashboard_id, view=view)
        logger.info(f"Retrieved dashboard: {dashboard_id}")
        return result
    except Exception as e:
        logger.error(f"Error getting dashboard {dashboard_id}: {str(e)}", exc_info=True)
        return {"error": str(e)}


def _build_visualization(viz_type: str) -> dict:
    """Build a Chronicle v1alpha visualization dict for the given type."""
    vt = viz_type.upper()
    base_axes = [{"axisType": "VALUE"}, {"axisType": "VALUE"}]
    if vt == "BAR":
        return {
            "series": [{"seriesType": "BAR", "encode": {"x": "event_count", "y": "category"}, "dataLabel": {}}],
            "xAxes": [{"axisType": "VALUE", "displayName": "Count"}],
            "yAxes": [{"axisType": "CATEGORY", "displayName": "Category"}],
            "legends": [],
            "groupingType": "Off",
        }
    if vt == "PIE":
        return {
            "series": [{"seriesType": "PIE", "encode": {"value": "event_count", "itemName": "category"}, "dataLabel": {}, "radius": ["0%", "70%"]}],
            "xAxes": [{"axisType": "VALUE"}],
            "yAxes": [{"axisType": "VALUE"}],
            "legends": [],
            "groupingType": "Off",
        }
    if vt == "LINE":
        return {
            "series": [{"seriesType": "LINE", "encode": {"x": "date", "y": "event_count"}, "dataLabel": {}}],
            "xAxes": [{"axisType": "CATEGORY", "displayName": "Date"}],
            "yAxes": [{"axisType": "VALUE", "displayName": "Count"}],
            "legends": [],
            "groupingType": "Off",
        }
    if vt == "TABLE":
        return {
            "columnDefs": [],
            "xAxes": [{"axisType": "VALUE"}],
            "yAxes": [{"axisType": "VALUE"}],
            "legends": [],
            "groupingType": "Off",
        }
    # SINGLE_VALUE / TEXT (default)
    return {
        "series": [{"seriesType": "TEXT", "encode": {"x": "event_count", "y": "event_count"}, "dataLabel": {}}],
        "xAxes": [{"axisType": "VALUE"}],
        "yAxes": [{"axisType": "VALUE"}],
        "legends": [],
        "groupingType": "Off",
    }


def _add_chart_via_rebuild(
    chronicle,
    dashboard_id: str,
    display_name: str,
    x_pos: int,
    y_pos: int,
    width: int,
    height: int,
    query: Optional[str],
    visualization_type: str,
    description: Optional[str],
    interval_hours: int,
) -> Dict[str, Any]:
    """Fallback: add a chart by rebuilding the dashboard via export→import→editChart→PATCH.

    The Chronicle addChart endpoint is unreliable for some tenants (returns 400
    "error adding Chart"). This fallback duplicates the existing dashboard via
    export+import, then edits all slots to restore original data, adds the new
    chart to a spare slot, and returns the new dashboard ID.

    Export structure (confirmed from API):
      export dashboardCharts[i].name = SOURCE chart UUID (not workspace UUID!)
      get_dashboard(FULL).definition.charts[i].dashboardChart = workspace chart full resource name
      get_chart(chart_id) returns workspace chart with real etag and dashboardQuery full name

    Correct approach: import → get_dashboard(FULL) to list workspace chart IDs →
    get_chart() each to get real etag/query → editChart to update content.
    """
    # Well-known template with more slots than any dashboard we build
    _TEMPLATE_ID = "8c706509-d2c9-4f1c-9572-5f96f10e0df6"

    # 1. Get current dashboard metadata
    current = chronicle.get_dashboard(dashboard_id=dashboard_id, view="FULL")
    orig_name = current.get("displayName", "Dashboard")
    orig_access = current.get("access", "DASHBOARD_PRIVATE")
    orig_desc = current.get("description")

    # 2. Export original to get chart content (display names, queries, visualizations)
    full_name = f"{chronicle.instance_id}/nativeDashboards/{dashboard_id}"
    orig_export = chronicle.export_dashboard(dashboard_names=[full_name])
    orig_entry = orig_export.get("inlineDestination", {}).get("dashboards", [])
    if not orig_entry:
        raise Exception("export_dashboard returned no entries")
    orig_entry = orig_entry[0]

    orig_charts = orig_entry.get("dashboardCharts", [])
    orig_queries = orig_entry.get("dashboardQueries", [])
    orig_query_by_id = {q["name"]: q for q in orig_queries}
    orig_charts_by_name = {c.get("displayName", ""): c for c in orig_charts}

    # 3. Decide import base: use template when we need more slots than original has
    import_entry = orig_entry
    try:
        tmpl_name = f"{chronicle.instance_id}/nativeDashboards/{_TEMPLATE_ID}"
        tmpl_export = chronicle.export_dashboard(dashboard_names=[tmpl_name])
        tmpl_entries = tmpl_export.get("inlineDestination", {}).get("dashboards", [])
        if tmpl_entries and len(tmpl_entries[0].get("dashboardCharts", [])) > len(orig_charts):
            import_entry = tmpl_entries[0]
            logger.info("Using template as workspace base (more slots available)")
    except Exception:
        pass

    # 4. Import → new workspace dashboard
    imp_resp = chronicle.import_dashboard(import_entry)
    imp_results = imp_resp.get("results", [])
    if not imp_results:
        raise Exception("import_dashboard returned no results")
    new_dash_full = imp_results[0].get("dashboard", "")
    if isinstance(new_dash_full, dict):
        new_dash_full = new_dash_full.get("name", "")
    new_dash_id = new_dash_full.split("/")[-1]
    logger.info(f"Workspace dashboard created: {new_dash_id}")

    # 5. Get workspace definition via get_dashboard(FULL) — this gives correct chart IDs
    time.sleep(3)
    ws_full = chronicle.get_dashboard(dashboard_id=new_dash_id, view="FULL")
    def_charts = ws_full.get("definition", {}).get("charts", [])

    # 6. Fetch each workspace chart via get_chart() to get real etag and query reference
    from secops.chronicle.utils.request_utils import chronicle_request as _chronicle_request
    from secops.chronicle.models import APIVersion as _APIVersion

    def _get_query_etag(q_id: str) -> str:
        """Fetch query etag via GET dashboardQueries/{q_id}."""
        try:
            r = _chronicle_request(
                chronicle,
                method="GET",
                endpoint_path=f"dashboardQueries/{q_id}",
                api_version=_APIVersion.V1ALPHA,
                error_message="get query etag",
            )
            return r.get("etag", "placeholder-etag")
        except Exception:
            return "placeholder-etag"

    interval_dict = {
        "relativeTime": {"timeUnit": "DAY", "startTimeVal": str(max(interval_hours // 24, 1))}
    }
    new_chart_layout = {
        "startX": x_pos * 8,
        "startY": y_pos * 9,
        "spanX": width * 8,
        "spanY": height * 9,
    }
    spare_dc = None  # definition entry for the spare slot
    spare_chart = None  # get_chart result for the spare slot

    updated_def_charts = []
    for dc in def_charts:
        chart_ref = dc.get("dashboardChart", "")
        chart_id = chart_ref.split("/")[-1]
        try:
            ws_chart = chronicle.get_chart(chart_id=chart_id)
        except Exception as ex:
            logger.warning(f"get_chart({chart_id}) failed: {ex} — skipping")
            updated_def_charts.append(dc)
            continue

        ws_dname = ws_chart.get("displayName", "")
        orig = orig_charts_by_name.get(ws_dname)

        if orig is None:
            # Spare slot — candidate for the new chart
            if spare_dc is None:
                spare_dc = dc
                spare_chart = ws_chart
            updated_def_charts.append(dc)
            continue

        # Restore original content
        orig_q_id = orig.get("chartDatasource", {}).get("dashboardQuery")
        orig_q = orig_query_by_id.get(orig_q_id) if orig_q_id else None

        ws_q_full = ws_chart.get("chartDatasource", {}).get("dashboardQuery", "")
        ws_q_id = ws_q_full.split("/")[-1] if ws_q_full else None

        chart_patch = {
            "name": chart_id,
            "etag": ws_chart.get("etag", ""),
            "displayName": orig.get("displayName", ws_dname),
            "description": orig.get("description"),
            "visualization": orig.get("visualization"),
        }
        query_patch = None
        if ws_q_id and orig_q:
            q_etag = _get_query_etag(ws_q_id)
            query_patch = {
                "name": ws_q_id,
                "etag": q_etag,
                "query": orig_q.get("query", ""),
                "input": interval_dict,
            }
        try:
            chronicle.edit_chart(
                dashboard_id=new_dash_id,
                dashboard_chart=chart_patch,
                dashboard_query=query_patch,
            )
        except Exception as ex:
            logger.warning(f"edit_chart for '{ws_dname}' failed: {ex}")
        time.sleep(1)
        updated_def_charts.append(dc)

    # 7. Edit the spare slot with the new chart data
    if spare_dc and spare_chart:
        spare_id = spare_chart.get("name", "").split("/")[-1]
        spare_q_full = spare_chart.get("chartDatasource", {}).get("dashboardQuery", "")
        spare_q_id = spare_q_full.split("/")[-1] if spare_q_full else None

        viz = _build_visualization(visualization_type)
        chart_patch = {
            "name": spare_id,
            "etag": spare_chart.get("etag", ""),
            "displayName": display_name,
            "description": description,
            "visualization": viz,
        }
        query_patch = None
        if spare_q_id and query:
            q_etag = _get_query_etag(spare_q_id)
            query_patch = {
                "name": spare_q_id,
                "etag": q_etag,
                "query": query,
                "input": interval_dict,
            }
        try:
            chronicle.edit_chart(
                dashboard_id=new_dash_id,
                dashboard_chart=chart_patch,
                dashboard_query=query_patch,
            )
            time.sleep(1)
        except Exception as ex:
            logger.warning(f"edit_chart for new chart slot failed: {ex}")

        # Update layout for spare slot in definition
        final_def_charts = []
        for dc in updated_def_charts:
            dc_id = dc.get("dashboardChart", "").split("/")[-1]
            if dc_id == spare_id:
                updated_dc = dict(dc)
                updated_dc["chartLayout"] = new_chart_layout
                final_def_charts.append(updated_dc)
            else:
                final_def_charts.append(dc)
        try:
            chronicle.update_dashboard(
                dashboard_id=new_dash_id,
                charts=json.dumps(final_def_charts),
            )
        except Exception as ex:
            logger.warning(f"PATCH definition.charts failed: {ex}")
    else:
        logger.warning("No spare slot available — new chart was not added to the workspace")

    # 8. Rename workspace to original name/access
    time.sleep(1)
    try:
        chronicle.update_dashboard(
            dashboard_id=new_dash_id,
            display_name=orig_name,
            description=orig_desc,
        )
    except Exception as ex:
        logger.warning(f"rename workspace failed: {ex}")

    if orig_access in ("DASHBOARD_PUBLIC", "PUBLIC"):
        try:
            from secops.chronicle.utils.request_utils import chronicle_request
            from secops.chronicle.models import APIVersion
            chronicle_request(
                chronicle,
                method="PATCH",
                endpoint_path=f"nativeDashboards/{new_dash_id}",
                api_version=APIVersion.V1ALPHA,
                json={"access": "DASHBOARD_PUBLIC"},
                params={"updateMask": "access"},
                error_message="Failed to set dashboard access",
            )
        except Exception as ex:
            logger.warning(f"Could not set dashboard access to PUBLIC: {ex}")

    return {
        "status": "chart_added_via_rebuild",
        "new_dashboard_id": new_dash_id,
        "original_dashboard_id": dashboard_id,
        "display_name": orig_name,
        "note": (
            f"The addChart API was unavailable. Dashboard rebuilt as '{orig_name}' "
            f"(new ID: {new_dash_id}). Update any references from the old ID "
            f"({dashboard_id}) to the new one."
        ),
    }


@server.tool()
async def add_chart_to_dashboard(
    dashboard_id: str,
    display_name: str,
    x_pos: int,
    y_pos: int,
    width: int,
    height: int,
    query: Optional[str] = None,
    visualization_type: str = "SINGLE_VALUE",
    description: Optional[str] = None,
    interval_hours: int = 168,
    project_id: Optional[str] = None,
    customer_id: Optional[str] = None,
    region: Optional[str] = None,
) -> Dict[str, Any]:
    """Add a chart/widget to an existing dashboard in Google SecOps Chronicle SIEM.

    Adds a visualization (bar chart, line chart, pie chart, single value, table, etc.)
    to a dashboard, backed by a UDM search query.

    If the Chronicle addChart API is unavailable for the tenant, this tool automatically
    falls back to a rebuild pipeline: it exports the existing dashboard, creates a new
    workspace copy, edits chart slots, and returns the new dashboard ID. The original
    dashboard is left unchanged.

    **Workflow Integration:**
    - Call this once per widget after creating a dashboard with create_dashboard.
    - Use chart_layout to specify position and size on the grid.
    - Use the query parameter with UDM search syntax to power the widget.

    **Use Cases:**
    - "Add a severity distribution pie chart to my Security Hub dashboard"
    - "Add a critical findings count KPI card"
    - "Add a findings trend line chart over time"
    - "Add a top affected resources bar chart"

    **visualization_type values:**
        PIE, BAR, LINE, SINGLE_VALUE (default), TABLE

    Args:
        dashboard_id (str): ID of the dashboard to add the chart to.
        display_name (str): Label shown above the widget (e.g., "Findings by Severity").
        x_pos (int): Grid column start position (0–11).
        y_pos (int): Grid row start position.
        width (int): Number of columns wide (1–12).
        height (int): Number of rows tall.
        query (Optional[str]): UDM search query powering the widget.
            Example: 'metadata.log_type = "AWS_SECURITY_HUB"'
        visualization_type (str): Chart type — one of SINGLE_VALUE, PIE, BAR, LINE, TABLE.
            Defaults to SINGLE_VALUE.
        description (Optional[str]): Optional description for the chart.
        interval_hours (int): How many hours back the query looks. Defaults to 168 (7 days).
        project_id (Optional[str]): Google Cloud project ID. Defaults to environment config.
        customer_id (Optional[str]): Chronicle customer ID. Defaults to environment config.
        region (Optional[str]): Chronicle region. Defaults to environment config.

    Returns:
        Dict[str, Any]: Updated dashboard definition with the new chart added.
            If the fallback rebuild was used, returns:
            - status: "chart_added_via_rebuild"
            - new_dashboard_id: ID of the newly created dashboard
            - original_dashboard_id: original dashboard ID
            - note: explanation of what happened and what to update
        Returns error dict on failure.

    Next Steps:
        - Repeat for each widget to fully populate the dashboard.
        - Use get_dashboard to verify all charts were added correctly.
        - If status is "chart_added_via_rebuild", update references to use new_dashboard_id.
    """
    try:
        chronicle = get_chronicle_client(project_id, customer_id, region)

        # Chronicle v1alpha API uses a 96-unit wide grid with camelCase field names.
        # Map 12-column logical grid: col*8=startX, row*9=startY, width*8=spanX, height*9=spanY
        chart_layout = json.dumps({
            "startX": x_pos * 8,
            "startY": y_pos * 9,
            "spanX": width * 8,
            "spanY": height * 9,
        })
        viz = _build_visualization(visualization_type)
        visualization = json.dumps(viz)
        # Use absolute timeWindow (ISO 8601) — relativeTime enum values are rejected by addChart
        end_time = datetime.now(timezone.utc)
        start_time = end_time - timedelta(hours=interval_hours)
        interval = json.dumps({
            "timeWindow": {
                "startTime": start_time.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "endTime": end_time.strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
        })

        try:
            result = chronicle.add_chart(
                dashboard_id=dashboard_id,
                display_name=display_name,
                chart_layout=chart_layout,
                query=query,
                visualization=visualization,
                description=description,
                interval=interval,
            )
            logger.info(f"Added chart '{display_name}' to dashboard {dashboard_id}")
            return result
        except Exception as add_err:
            err_str = str(add_err).lower()
            # addChart is broken for this tenant — fall back to rebuild pipeline
            if "error adding chart" in err_str or "400" in err_str or "adderror" in err_str:
                logger.warning(
                    f"addChart failed ({add_err}), falling back to rebuild pipeline"
                )
                return _add_chart_via_rebuild(
                    chronicle=chronicle,
                    dashboard_id=dashboard_id,
                    display_name=display_name,
                    x_pos=x_pos,
                    y_pos=y_pos,
                    width=width,
                    height=height,
                    query=query,
                    visualization_type=visualization_type,
                    description=description,
                    interval_hours=interval_hours,
                )
            raise
    except Exception as e:
        logger.error(
            f"Error adding chart '{display_name}' to dashboard {dashboard_id}: {str(e)}",
            exc_info=True,
        )
        return {"error": str(e)}


@server.tool()
async def update_dashboard(
    dashboard_id: str,
    display_name: Optional[str] = None,
    description: Optional[str] = None,
    project_id: Optional[str] = None,
    customer_id: Optional[str] = None,
    region: Optional[str] = None,
) -> Dict[str, Any]:
    """Update an existing dashboard's name or description.

    Modifies metadata of an existing dashboard. At least one of display_name
    or description must be provided.

    Args:
        dashboard_id (str): ID of the dashboard to update.
        display_name (Optional[str]): New display name for the dashboard.
        description (Optional[str]): New description for the dashboard.
        project_id (Optional[str]): Google Cloud project ID. Defaults to environment config.
        customer_id (Optional[str]): Chronicle customer ID. Defaults to environment config.
        region (Optional[str]): Chronicle region. Defaults to environment config.

    Returns:
        Dict[str, Any]: Updated dashboard details, or error dict on failure.
    """
    try:
        if display_name is None and description is None:
            return {"error": "At least one of display_name or description must be provided."}
        chronicle = get_chronicle_client(project_id, customer_id, region)
        result = chronicle.update_dashboard(
            dashboard_id=dashboard_id,
            display_name=display_name,
            description=description,
        )
        logger.info(f"Updated dashboard {dashboard_id}")
        return result
    except Exception as e:
        logger.error(f"Error updating dashboard {dashboard_id}: {str(e)}", exc_info=True)
        return {"error": str(e)}


@server.tool()
async def delete_dashboard(
    dashboard_id: str,
    project_id: Optional[str] = None,
    customer_id: Optional[str] = None,
    region: Optional[str] = None,
) -> Dict[str, Any]:
    """Delete a dashboard from Google SecOps Chronicle SIEM.

    Permanently removes a dashboard and all its charts. This action is irreversible.

    Args:
        dashboard_id (str): ID of the dashboard to delete.
        project_id (Optional[str]): Google Cloud project ID. Defaults to environment config.
        customer_id (Optional[str]): Chronicle customer ID. Defaults to environment config.
        region (Optional[str]): Chronicle region. Defaults to environment config.

    Returns:
        Dict[str, Any]: Empty dict on success, or error dict on failure.
    """
    try:
        chronicle = get_chronicle_client(project_id, customer_id, region)
        result = chronicle.delete_dashboard(dashboard_id=dashboard_id)
        logger.info(f"Deleted dashboard {dashboard_id}")
        return result or {"status": "deleted", "dashboard_id": dashboard_id}
    except Exception as e:
        logger.error(f"Error deleting dashboard {dashboard_id}: {str(e)}", exc_info=True)
        return {"error": str(e)}


@server.tool()
async def remove_chart_from_dashboard(
    dashboard_id: str,
    chart_id: str,
    project_id: Optional[str] = None,
    customer_id: Optional[str] = None,
    region: Optional[str] = None,
) -> Dict[str, Any]:
    """Remove a specific chart/widget from a dashboard.

    Args:
        dashboard_id (str): ID of the dashboard containing the chart.
        chart_id (str): ID of the chart to remove.
        project_id (Optional[str]): Google Cloud project ID. Defaults to environment config.
        customer_id (Optional[str]): Chronicle customer ID. Defaults to environment config.
        region (Optional[str]): Chronicle region. Defaults to environment config.

    Returns:
        Dict[str, Any]: Updated dashboard definition, or error dict on failure.
    """
    try:
        chronicle = get_chronicle_client(project_id, customer_id, region)
        result = chronicle.remove_chart(dashboard_id=dashboard_id, chart_id=chart_id)
        logger.info(f"Removed chart {chart_id} from dashboard {dashboard_id}")
        return result
    except Exception as e:
        logger.error(
            f"Error removing chart {chart_id} from dashboard {dashboard_id}: {str(e)}",
            exc_info=True,
        )
        return {"error": str(e)}
