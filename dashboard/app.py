"""FastAPI dashboard serving the approval queue and report history."""

import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

sys.path.insert(0, str(Path(__file__).parent.parent))

from dotenv import load_dotenv

load_dotenv()

from dashboard.db import get_db
from agents.guardrail import load_allowlist

app = FastAPI(title="Argus Dashboard")


class ApproveRequest(BaseModel):
    actions: Optional[List[str]] = None


class EditRequest(BaseModel):
    report: str


@app.get("/api/reports/pending", response_model=List[Dict[str, Any]])
def get_pending_reports():
    db = get_db()
    return db.get_pending()


@app.get("/api/reports", response_model=List[Dict[str, Any]])
def get_all_reports():
    db = get_db()
    return db.get_all()


@app.get("/api/reports/{report_id}", response_model=Dict[str, Any])
def get_report(report_id: str):
    db = get_db()
    report = db.get_by_id(report_id)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    return report


@app.post("/api/reports/{report_id}/approve")
def approve_report(report_id: str, body: ApproveRequest = ApproveRequest()):
    db = get_db()
    success = db.approve(report_id, body.actions)
    if not success:
        raise HTTPException(status_code=404, detail="Report not found")
    return {"status": "approved", "report_id": report_id}


@app.post("/api/reports/{report_id}/reject")
def reject_report(report_id: str):
    db = get_db()
    success = db.reject(report_id)
    if not success:
        raise HTTPException(status_code=404, detail="Report not found")
    return {"status": "rejected", "report_id": report_id}


@app.put("/api/reports/{report_id}")
def edit_report(report_id: str, body: EditRequest):
    db = get_db()
    success = db.edit_report(report_id, body.report)
    if not success:
        raise HTTPException(status_code=404, detail="Report not found")
    return {"status": "updated", "report_id": report_id}


@app.get("/api/allowlist")
def get_allowlist():
    """Return the configured action allowlist (for the approve-AI action picker)."""
    return [a for a in load_allowlist() if a.get("enabled", True)]


@app.get("/api/stats")
def get_stats():
    db = get_db()
    return db.get_stats()


DASHBOARD_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Argus Dashboard</title>
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0d1117; color: #c9d1d9; padding: 20px; }
  .container { max-width: 1200px; margin: 0 auto; }
  header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 24px; padding-bottom: 16px; border-bottom: 1px solid #30363d; }
  h1 { font-size: 24px; color: #58a6ff; }
  .stats { display: flex; gap: 16px; }
  .stat { background: #161b22; padding: 12px 20px; border-radius: 8px; border: 1px solid #30363d; text-align: center; }
  .stat-value { font-size: 24px; font-weight: bold; }
  .stat-label { font-size: 12px; color: #8b949e; text-transform: uppercase; }
  .stat.pending .stat-value { color: #f0883e; }
  .stat.approved .stat-value { color: #3fb950; }
  .stat.rejected .stat-value { color: #f85149; }
  .stat.total .stat-value { color: #58a6ff; }
  .tabs { display: flex; gap: 8px; margin-bottom: 16px; }
  .tab { padding: 8px 16px; border: 1px solid #30363d; border-radius: 6px; cursor: pointer; background: #161b22; color: #c9d1d9; font-size: 14px; }
  .tab.active { background: #1f6feb; border-color: #1f6feb; color: #fff; }
  .report-card { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 20px; margin-bottom: 16px; }
  .report-card.pending { border-left: 4px solid #f0883e; }
  .report-card.approved { border-left: 4px solid #3fb950; }
  .report-card.rejected { border-left: 4px solid #f85149; }
  .report-meta { display: flex; gap: 16px; font-size: 13px; color: #8b949e; margin-bottom: 12px; }
  .report-meta span { display: flex; align-items: center; gap: 4px; }
  .report-content { font-size: 14px; line-height: 1.6; max-height: 400px; overflow-y: auto; background: #0d1117; padding: 16px; border-radius: 6px; margin-bottom: 12px; }
  .report-content h2 { font-size: 16px; margin: 12px 0 4px; color: #58a6ff; }
  .report-content h3 { font-size: 14px; margin: 8px 0 4px; color: #c9d1d9; }
  .report-content strong { color: #f0f6fc; }
  .report-actions { display: flex; gap: 8px; }
  .btn { padding: 8px 16px; border: 1px solid #30363d; border-radius: 6px; cursor: pointer; font-size: 14px; background: #21262d; color: #c9d1d9; }
  .btn:hover { background: #30363d; }
  .btn-approve { background: #238636; border-color: #238636; color: #fff; }
  .btn-approve:hover { background: #2ea043; }
  .btn-reject { background: #da3633; border-color: #da3633; color: #fff; }
  .btn-reject:hover { background: #f85149; }
  .btn-edit { background: #1f6feb; border-color: #1f6feb; color: #fff; }
  .btn-edit:hover { background: #388bfd; }
  textarea { width: 100%; min-height: 300px; background: #0d1117; color: #c9d1d9; border: 1px solid #30363d; border-radius: 6px; padding: 12px; font-family: monospace; font-size: 13px; margin-bottom: 8px; }
  .checkbox-group { margin: 8px 0; }
  .checkbox-group label { display: block; margin: 4px 0; font-size: 13px; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 12px; font-size: 11px; font-weight: 600; text-transform: uppercase; }
  .badge.pending { background: #f0883e; color: #000; }
  .badge.approved { background: #3fb950; color: #000; }
  .badge.rejected { background: #f85149; color: #fff; }
  .empty { text-align: center; padding: 40px; color: #8b949e; }
  .hidden { display: none; }
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>Argus</h1>
    <div class="stats">
      <div class="stat pending"><div class="stat-value" id="pending-count">0</div><div class="stat-label">Pending</div></div>
      <div class="stat approved"><div class="stat-value" id="approved-count">0</div><div class="stat-label">Approved</div></div>
      <div class="stat rejected"><div class="stat-value" id="rejected-count">0</div><div class="stat-label">Rejected</div></div>
      <div class="stat total"><div class="stat-value" id="total-count">0</div><div class="stat-label">Total</div></div>
    </div>
  </header>

  <div class="tabs">
    <div class="tab active" data-tab="pending" onclick="switchTab('pending')">Pending Review</div>
    <div class="tab" data-tab="history" onclick="switchTab('history')">History</div>
  </div>

  <div id="pending-view"></div>
  <div id="history-view" class="hidden"></div>
</div>

<script>
let currentEditId = null;

async function fetchJSON(url) {
  const r = await fetch(url);
  return r.json();
}

async function loadStats() {
  const stats = await fetchJSON('/api/stats');
  document.getElementById('pending-count').textContent = stats.pending;
  document.getElementById('approved-count').textContent = stats.approved;
  document.getElementById('rejected-count').textContent = stats.rejected;
  document.getElementById('total-count').textContent = stats.total;
}

function renderReports(reports, viewId) {
  const container = document.getElementById(viewId);
  if (!reports.length) {
    container.innerHTML = '<div class="empty">No reports to display.</div>';
    return;
  }
  container.innerHTML = reports.map(r => renderReportCard(r)).join('');
}

function renderReportCard(r) {
  const created = new Date(r.created_at * 1000).toLocaleString();
  const approvedInfo = r.status === 'approved' && r.approved_actions && r.approved_actions.length
    ? `<div class="report-meta" style="margin-top:8px"><span>Executed: ${r.approved_actions.join(', ')}</span></div>`
    : '';
  return `
    <div class="report-card ${r.status}">
      <div class="report-meta">
        <span>${created}</span>
        <span>ID: ${r.id.slice(0, 8)}...</span>
        <span class="badge ${r.status}">${r.status}</span>
      </div>
      <div class="report-content" id="content-${r.id}">${renderMarkdown(r.report)}</div>
      <div id="action-picker-${r.id}" class="checkbox-group hidden"></div>
      <div id="actions-${r.id}" class="report-actions">
        ${r.status === 'pending' ? `
          <button class="btn btn-approve" onclick="approveReport('${r.id}')">Approve</button>
          <button class="btn btn-reject" onclick="rejectReport('${r.id}')">Reject</button>
          <button class="btn btn-edit" onclick="editReport('${r.id}')">Edit</button>
        ` : ''}
      </div>
      ${r.status === 'pending' ? actionPicker(r) : ''}
      ${approvedInfo}
    </div>
  `;
}

function actionPicker(r) {
  const picker = document.getElementById('action-picker-' + r.id);
  if (!picker) return '';
  picker.innerHTML =
    `<div style="font-size:12px;color:#8b949e;margin:4px 0">Actions to execute on approval:</div>` +
    (window.argusAllowlist || []).map(a =>
      `<label><input type="checkbox" value="${a.name}" id="act-${r.id}-${a.name}"> ${a.name}</label>`
    ).join('') +
    `<div style="margin-top:6px"><button class="btn" onclick="approveReport('${r.id}')">Approve</button></div>`;
  picker.classList.remove('hidden');
  return '';
}

async function loadAllowlist() {
  try {
    window.argusAllowlist = await (await fetch('/api/allowlist')).json();
  } catch (e) { window.argusAllowlist = []; }
}
window.addEventListener('DOMContentLoaded', loadAllowlist);

function renderMarkdown(text) {
  if (!text) return '';
  let html = text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/^### (.*$)/gm, '<h3>$1</h3>')
    .replace(/^## (.*$)/gm, '<h2>$1</h2>')
    .replace(/^# (.*$)/gm, '<h1>$1</h1>')
    .replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    .replace(/^- (.*$)/gm, '• $1')
    .replace(/\\n/g, '<br>');
  return html;
}

async function approveReport(id) {
  const checks = document.querySelectorAll(`#action-picker-${id} input[type="checkbox"]:checked`);
  const actions = Array.from(checks).map(c => c.value);
  const payload = actions.length ? {actions: actions} : {};
  const r = await fetch('/api/reports/' + id + '/approve', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(payload),
  });
  if (r.ok) {
    loadPending();
    loadStats();
    loadHistory();
  }
}

async function rejectReport(id) {
  const r = await fetch('/api/reports/' + id + '/reject', {method: 'POST'});
  if (r.ok) {
    loadPending();
    loadStats();
    loadHistory();
  }
}

function editReport(id) {
  currentEditId = id;
  const content = document.getElementById('content-' + id);
  const actions = document.getElementById('actions-' + id);
  const currentText = content.textContent;
  content.innerHTML = '<textarea id="edit-textarea">' + currentText.replace(/</g, '&lt;') + '</textarea>';
  actions.innerHTML = `
    <button class="btn btn-approve" onclick="saveEdit('${id}')">Save</button>
    <button class="btn btn-reject" onclick="cancelEdit('${id}')">Cancel</button>
  `;
}

async function saveEdit(id) {
  const textarea = document.getElementById('edit-textarea');
  const r = await fetch('/api/reports/' + id, {
    method: 'PUT',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({report: textarea.value}),
  });
  if (r.ok) {
    currentEditId = null;
    loadPending();
    loadStats();
    loadHistory();
  }
}

function cancelEdit(id) {
  currentEditId = null;
  loadPending();
}

function switchTab(tab) {
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelector(`[data-tab="${tab}"]`).classList.add('active');
  document.getElementById('pending-view').classList.toggle('hidden', tab !== 'pending');
  document.getElementById('history-view').classList.toggle('hidden', tab !== 'history');
}

async function loadPending() {
  const reports = await fetchJSON('/api/reports/pending');
  renderReports(reports, 'pending-view');
}

async function loadHistory() {
  const reports = await fetchJSON('/api/reports');
  const history = reports.filter(r => r.status !== 'pending');
  renderReports(history, 'history-view');
}

async function init() {
  await loadPending();
  await loadHistory();
  await loadStats();
  setInterval(async () => {
    await loadPending();
    await loadStats();
  }, 10000);
}

init();
</script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def dashboard():
    return HTMLResponse(content=DASHBOARD_HTML)
