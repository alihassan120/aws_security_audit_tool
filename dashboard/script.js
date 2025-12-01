// Global state
let currentAuditData = null;
let allFindings = [];
let filteredFindings = [];

// DOM Elements
const elements = {
    runAuditBtn: document.getElementById('runAuditBtn'),
    loadAuditBtn: document.getElementById('loadAuditBtn'),
    configPanel: document.getElementById('configPanel'),
    loadPanel: document.getElementById('loadPanel'),
    startAuditBtn: document.getElementById('startAuditBtn'),
    cancelConfigBtn: document.getElementById('cancelConfigBtn'),
    cancelLoadBtn: document.getElementById('cancelLoadBtn'),
    fileInput: document.getElementById('fileInput'),
    auditProgress: document.getElementById('auditProgress'),
    lambdaUrl: document.getElementById('lambdaUrl'),
    accountIds: document.getElementById('accountIds'),
    summarySection: document.getElementById('summarySection'),
    controlsSection: document.getElementById('controlsSection'),
    findingsSection: document.getElementById('findingsSection'),
    emptyState: document.getElementById('emptyState'),
    findingsContainer: document.getElementById('findingsContainer'),
    severityFilter: document.getElementById('severityFilter'),
    serviceFilter: document.getElementById('serviceFilter'),
    findingTypeFilter: document.getElementById('findingTypeFilter'),
    searchInput: document.getElementById('searchInput'),
    exportJsonBtn: document.getElementById('exportJsonBtn'),
    exportCsvBtn: document.getElementById('exportCsvBtn'),
    exportHtmlBtn: document.getElementById('exportHtmlBtn')
};

// Initialize
document.addEventListener('DOMContentLoaded', () => {
    loadSavedConfig();
    setupEventListeners();
});

function setupEventListeners() {
    elements.runAuditBtn.addEventListener('click', showConfigPanel);
    elements.loadAuditBtn.addEventListener('click', showLoadPanel);
    elements.startAuditBtn.addEventListener('click', runAudit);
    elements.cancelConfigBtn.addEventListener('click', hideConfigPanel);
    elements.cancelLoadBtn.addEventListener('click', hideLoadPanel);
    elements.fileInput.addEventListener('change', handleFileLoad);

    // Filters
    elements.severityFilter.addEventListener('change', applyFilters);
    elements.serviceFilter.addEventListener('change', applyFilters);
    elements.findingTypeFilter.addEventListener('change', applyFilters);
    elements.searchInput.addEventListener('input', applyFilters);

    // Export buttons
    elements.exportJsonBtn.addEventListener('click', exportAsJson);
    elements.exportCsvBtn.addEventListener('click', exportAsCsv);
    elements.exportHtmlBtn.addEventListener('click', exportAsHtml);
}

function showConfigPanel() {
    elements.configPanel.style.display = 'block';
    elements.loadPanel.style.display = 'none';
}

function hideConfigPanel() {
    elements.configPanel.style.display = 'none';
}

function showLoadPanel() {
    elements.loadPanel.style.display = 'block';
    elements.configPanel.style.display = 'none';
}

function hideLoadPanel() {
    elements.loadPanel.style.display = 'none';
}

function loadSavedConfig() {
    const savedUrl = localStorage.getItem('lambdaUrl');
    if (savedUrl) {
        elements.lambdaUrl.value = savedUrl;
    }
}

function saveConfig() {
    localStorage.setItem('lambdaUrl', elements.lambdaUrl.value);
}

async function runAudit() {
    const lambdaUrl = elements.lambdaUrl.value.trim();
    if (!lambdaUrl) {
        alert('Please enter a Lambda function URL');
        return;
    }

    saveConfig();

    // Show progress
    elements.auditProgress.style.display = 'block';
    elements.startAuditBtn.disabled = true;

    try {
        // Prepare request payload
        const payload = {};
        const accountIds = elements.accountIds.value.trim();
        if (accountIds) {
            payload.accounts = accountIds.split(',').map(id => id.trim());
        }

        // Call Lambda function
        const response = await fetch(lambdaUrl, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify(payload)
        });

        if (!response.ok) {
            throw new Error(`HTTP ${response.status}: ${response.statusText}`);
        }

        const data = await response.json();

        // Handle both direct response and wrapped response
        const auditData = data.body ? JSON.parse(data.body) : data;

        loadAuditData(auditData);
        hideConfigPanel();
    } catch (error) {
        console.error('Error running audit:', error);
        alert(`Error running audit: ${error.message}`);
    } finally {
        elements.auditProgress.style.display = 'none';
        elements.startAuditBtn.disabled = false;
    }
}

function handleFileLoad(event) {
    const file = event.target.files[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = (e) => {
        try {
            const data = JSON.parse(e.target.result);
            loadAuditData(data);
            hideLoadPanel();
        } catch (error) {
            alert('Error parsing JSON file: ' + error.message);
        }
    };
    reader.readAsText(file);
}

function loadAuditData(data) {
    currentAuditData = data;
    allFindings = data.findings || [];

    // Update summary
    updateSummary(data);

    // Populate filters
    populateFilters();

    // Display findings
    filteredFindings = [...allFindings];
    displayFindings();

    // Show sections
    elements.emptyState.style.display = 'none';
    elements.summarySection.style.display = 'block';
    elements.controlsSection.style.display = 'flex';
    elements.findingsSection.style.display = 'block';
}

function updateSummary(data) {
    // Update counts
    const summary = data.summary || {};
    document.getElementById('totalFindings').textContent = summary.total_findings || 0;
    document.getElementById('criticalCount').textContent = summary.critical || 0;
    document.getElementById('highCount').textContent = summary.high || 0;
    document.getElementById('mediumCount').textContent = summary.medium || 0;
    document.getElementById('lowCount').textContent = summary.low || 0;
    document.getElementById('infoCount').textContent = summary.info || 0;

    // Update timestamp
    const timestamp = new Date(data.timestamp).toLocaleString();
    document.getElementById('auditTimestamp').textContent = `Audit Time: ${timestamp}`;

    // Update audit ID
    document.getElementById('auditId').textContent = `ID: ${data.audit_id || 'N/A'}`;

    // Update services audited
    const servicesContainer = document.getElementById('servicesAudited');
    servicesContainer.innerHTML = '';
    (data.services_audited || []).forEach(service => {
        const badge = document.createElement('span');
        badge.className = 'service-badge';
        badge.textContent = service;
        servicesContainer.appendChild(badge);
    });
}

function populateFilters() {
    // Get unique services
    const services = [...new Set(allFindings.map(f => f.service))].sort();
    elements.serviceFilter.innerHTML = '<option value="">All Services</option>';
    services.forEach(service => {
        const option = document.createElement('option');
        option.value = service;
        option.textContent = service;
        elements.serviceFilter.appendChild(option);
    });

    // Get unique finding types
    const findingTypes = [...new Set(allFindings.map(f => f.finding_type))].sort();
    elements.findingTypeFilter.innerHTML = '<option value="">All Types</option>';
    findingTypes.forEach(type => {
        const option = document.createElement('option');
        option.value = type;
        option.textContent = formatFindingType(type);
        elements.findingTypeFilter.appendChild(option);
    });
}

function formatFindingType(type) {
    return type.split('_').map(word =>
        word.charAt(0).toUpperCase() + word.slice(1)
    ).join(' ');
}

function applyFilters() {
    const severityFilter = elements.severityFilter.value.toLowerCase();
    const serviceFilter = elements.serviceFilter.value;
    const findingTypeFilter = elements.findingTypeFilter.value;
    const searchTerm = elements.searchInput.value.toLowerCase();

    filteredFindings = allFindings.filter(finding => {
        // Severity filter
        if (severityFilter && finding.severity.toLowerCase() !== severityFilter) {
            return false;
        }

        // Service filter
        if (serviceFilter && finding.service !== serviceFilter) {
            return false;
        }

        // Finding type filter
        if (findingTypeFilter && finding.finding_type !== findingTypeFilter) {
            return false;
        }

        // Search filter
        if (searchTerm) {
            const searchableText = [
                finding.title,
                finding.description,
                finding.resource,
                finding.resource_name,
                finding.recommendation
            ].join(' ').toLowerCase();

            if (!searchableText.includes(searchTerm)) {
                return false;
            }
        }

        return true;
    });

    displayFindings();
}

function displayFindings() {
    elements.findingsContainer.innerHTML = '';

    if (filteredFindings.length === 0) {
        elements.findingsContainer.innerHTML = '<p style="text-align: center; color: #718096; padding: 40px;">No findings match the current filters.</p>';
        document.getElementById('displayedCount').textContent = '0 findings';
        return;
    }

    // Update count
    document.getElementById('displayedCount').textContent =
        `Showing ${filteredFindings.length} of ${allFindings.length} findings`;

    // Sort by severity (critical first)
    const severityOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    filteredFindings.sort((a, b) => {
        const severityA = severityOrder[a.severity.toLowerCase()] || 5;
        const severityB = severityOrder[b.severity.toLowerCase()] || 5;
        return severityA - severityB;
    });

    // Create finding cards
    filteredFindings.forEach(finding => {
        const card = createFindingCard(finding);
        elements.findingsContainer.appendChild(card);
    });
}

function createFindingCard(finding) {
    const card = document.createElement('div');
    card.className = `finding-card ${finding.severity.toLowerCase()}`;

    // Header
    const header = document.createElement('div');
    header.className = 'finding-header';

    const title = document.createElement('div');
    title.className = 'finding-title';
    title.textContent = finding.title;

    const badges = document.createElement('div');
    badges.className = 'finding-badges';

    const severityBadge = document.createElement('span');
    severityBadge.className = `severity-badge ${finding.severity.toLowerCase()}`;
    severityBadge.textContent = finding.severity;
    badges.appendChild(severityBadge);

    const serviceBadge = document.createElement('span');
    serviceBadge.className = 'service-badge-small';
    serviceBadge.textContent = finding.service;
    badges.appendChild(serviceBadge);

    header.appendChild(title);
    header.appendChild(badges);
    card.appendChild(header);

    // Resource
    if (finding.resource) {
        const resource = document.createElement('div');
        resource.className = 'finding-resource';
        const resourceText = finding.resource_name
            ? `${finding.resource_name} (${finding.resource})`
            : finding.resource;
        resource.textContent = `Resource: ${resourceText}`;
        if (finding.region) {
            resource.textContent += ` | Region: ${finding.region}`;
        }
        card.appendChild(resource);
    }

    // Description
    const description = document.createElement('div');
    description.className = 'finding-description';
    description.textContent = finding.description;
    card.appendChild(description);

    // Recommendation
    if (finding.recommendation) {
        const recommendation = document.createElement('div');
        recommendation.className = 'finding-recommendation';
        recommendation.innerHTML = `<strong>Recommendation:</strong> ${finding.recommendation}`;
        card.appendChild(recommendation);
    }

    // Details (collapsible)
    if (finding.details && Object.keys(finding.details).length > 0) {
        const details = document.createElement('div');
        details.className = 'finding-details';

        const detailsGrid = document.createElement('div');
        detailsGrid.className = 'details-grid';

        Object.entries(finding.details).forEach(([key, value]) => {
            const detailItem = document.createElement('div');
            detailItem.className = 'detail-item';

            const label = document.createElement('div');
            label.className = 'detail-label';
            label.textContent = formatFindingType(key);

            const valueDiv = document.createElement('div');
            valueDiv.className = 'detail-value';
            valueDiv.textContent = typeof value === 'object'
                ? JSON.stringify(value, null, 2)
                : String(value);

            detailItem.appendChild(label);
            detailItem.appendChild(valueDiv);
            detailsGrid.appendChild(detailItem);
        });

        details.appendChild(detailsGrid);
        card.appendChild(details);

        // Toggle details on click
        card.style.cursor = 'pointer';
        card.addEventListener('click', () => {
            card.classList.toggle('expanded');
        });
    }

    return card;
}

// Export Functions
function exportAsJson() {
    const dataStr = JSON.stringify(currentAuditData, null, 2);
    const blob = new Blob([dataStr], { type: 'application/json' });
    downloadFile(blob, `aws-security-audit-${getTimestamp()}.json`);
}

function exportAsCsv() {
    const headers = [
        'Severity',
        'Service',
        'Resource Type',
        'Resource',
        'Region',
        'Finding Type',
        'Title',
        'Description',
        'Recommendation'
    ];

    const rows = filteredFindings.map(f => [
        f.severity,
        f.service,
        f.resource_type || '',
        f.resource || '',
        f.region || '',
        f.finding_type,
        f.title,
        f.description,
        f.recommendation || ''
    ]);

    const csvContent = [
        headers.join(','),
        ...rows.map(row => row.map(cell => `"${String(cell).replace(/"/g, '""')}"`).join(','))
    ].join('\n');

    const blob = new Blob([csvContent], { type: 'text/csv' });
    downloadFile(blob, `aws-security-audit-${getTimestamp()}.csv`);
}

function exportAsHtml() {
    const html = `
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AWS Security Audit Report</title>
    <style>
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
            background: #f7fafc;
        }
        h1 { color: #2d3748; }
        .summary {
            background: white;
            padding: 20px;
            border-radius: 8px;
            margin-bottom: 20px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        .finding {
            background: white;
            border-left: 5px solid #cbd5e0;
            padding: 20px;
            margin-bottom: 15px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        .finding.critical { border-left-color: #f56565; }
        .finding.high { border-left-color: #ed8936; }
        .finding.medium { border-left-color: #ecc94b; }
        .finding.low { border-left-color: #48bb78; }
        .finding.info { border-left-color: #4299e1; }
        .severity {
            display: inline-block;
            padding: 4px 12px;
            border-radius: 12px;
            font-size: 0.85rem;
            font-weight: bold;
            text-transform: uppercase;
        }
        .severity.critical { background: #fed7d7; color: #c53030; }
        .severity.high { background: #feebc8; color: #c05621; }
        .severity.medium { background: #fefcbf; color: #b7791f; }
        .severity.low { background: #c6f6d5; color: #2f855a; }
        .severity.info { background: #bee3f8; color: #2c5282; }
        .recommendation {
            background: #edf2f7;
            padding: 12px;
            border-left: 3px solid #4299e1;
            margin-top: 12px;
            border-radius: 4px;
        }
    </style>
</head>
<body>
    <h1>AWS Security Audit Report</h1>

    <div class="summary">
        <h2>Summary</h2>
        <p><strong>Audit Time:</strong> ${new Date(currentAuditData.timestamp).toLocaleString()}</p>
        <p><strong>Total Findings:</strong> ${currentAuditData.summary.total_findings}</p>
        <p><strong>Critical:</strong> ${currentAuditData.summary.critical} |
           <strong>High:</strong> ${currentAuditData.summary.high} |
           <strong>Medium:</strong> ${currentAuditData.summary.medium} |
           <strong>Low:</strong> ${currentAuditData.summary.low} |
           <strong>Info:</strong> ${currentAuditData.summary.info}</p>
        <p><strong>Services Audited:</strong> ${currentAuditData.services_audited.join(', ')}</p>
    </div>

    <h2>Findings</h2>
    ${filteredFindings.map(f => `
        <div class="finding ${f.severity.toLowerCase()}">
            <h3>${f.title}</h3>
            <p><span class="severity ${f.severity.toLowerCase()}">${f.severity}</span>
               <strong>Service:</strong> ${f.service} |
               <strong>Resource:</strong> ${f.resource || 'N/A'}
               ${f.region ? ` | <strong>Region:</strong> ${f.region}` : ''}</p>
            <p>${f.description}</p>
            ${f.recommendation ? `<div class="recommendation"><strong>Recommendation:</strong> ${f.recommendation}</div>` : ''}
        </div>
    `).join('')}

    <footer style="margin-top: 40px; padding-top: 20px; border-top: 2px solid #e2e8f0; text-align: center; color: #718096;">
        <p>Generated on ${new Date().toLocaleString()}</p>
    </footer>
</body>
</html>
`;

    const blob = new Blob([html], { type: 'text/html' });
    downloadFile(blob, `aws-security-audit-${getTimestamp()}.html`);
}

function downloadFile(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
}

function getTimestamp() {
    const now = new Date();
    return now.toISOString().replace(/[:.]/g, '-').slice(0, -5);
}
