const scanBtn = document.getElementById('scanBtn');
const targetUrl = document.getElementById('targetUrl');
const statusSection = document.getElementById('statusSection');
const resultsSection = document.getElementById('resultsSection');
const errorSection = document.getElementById('errorSection');
const inputSection = document.querySelector('.input-section');
const findingsList = document.getElementById('findingsList');
const riskSummary = document.getElementById('riskSummary');
const targetDisplay = document.getElementById('targetDisplay');
const newScanBtn = document.getElementById('newScanBtn');
const errorCloseBtn = document.getElementById('errorCloseBtn');
const errorText = document.getElementById('errorText');

let pollInterval = null;

scanBtn.addEventListener('click', startScan);
targetUrl.addEventListener('keypress', (e) => {
    if (e.key === 'Enter') startScan();
});
newScanBtn.addEventListener('click', resetUI);
errorCloseBtn.addEventListener('click', resetUI);

async function startScan() {
    const target = targetUrl.value.trim();
    
    if (!target) {
        showError('Please enter a target URL');
        return;
    }
    
    scanBtn.disabled = true;
    hideAllSections();
    statusSection.classList.remove('hidden');
    
    try {
        const response = await fetch('/api/scan', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ target: target })
        });
        
        if (!response.ok) {
            const data = await response.json();
            throw new Error(data.error || 'Failed to start scan');
        }
        
        pollResults();
    } catch (error) {
        showError(error.message);
        scanBtn.disabled = false;
    }
}

async function pollResults() {
    if (pollInterval) clearInterval(pollInterval);
    
    pollInterval = setInterval(async () => {
        try {
            const response = await fetch('/api/results');
            const data = await response.json();
            
            if (data.status === 'complete') {
                clearInterval(pollInterval);
                displayResults(data);
                statusSection.classList.add('hidden');
                resultsSection.classList.remove('hidden');
                scanBtn.disabled = false;
            } else if (data.status === 'error') {
                clearInterval(pollInterval);
                showError(data.error || 'Scan error occurred');
                scanBtn.disabled = false;
            }
        } catch (error) {
            clearInterval(pollInterval);
            showError('Failed to fetch results: ' + error.message);
            scanBtn.disabled = false;
        }
    }, 500);
}

function displayResults(data) {
    targetDisplay.textContent = `Target: ${data.target}`;
    
    // Count risks
    const riskCounts = {
        CRITICAL: 0,
        HIGH: 0,
        MEDIUM: 0,
        LOW: 0
    };
    
    data.results.forEach(result => {
        if (riskCounts.hasOwnProperty(result.risk)) {
            riskCounts[result.risk]++;
        }
    });
    
    // Update risk summary
    document.querySelector('.risk-stat.critical .risk-count').textContent = riskCounts.CRITICAL;
    document.querySelector('.risk-stat.high .risk-count').textContent = riskCounts.HIGH;
    document.querySelector('.risk-stat.medium .risk-count').textContent = riskCounts.MEDIUM;
    document.querySelector('.risk-stat.low .risk-count').textContent = riskCounts.LOW;
    
    // Display findings
    if (data.results.length === 0) {
        findingsList.innerHTML = '<div style="text-align: center; color: #66bb66; padding: 30px;">✓ No vulnerabilities found!</div>';
    } else {
        findingsList.innerHTML = data.results.map(result => createFindingElement(result)).join('');
    }
}

function createFindingElement(result) {
    const riskClass = result.risk.toLowerCase();
    
    let details = '';
    for (const [key, value] of Object.entries(result)) {
        if (key !== 'type' && key !== 'risk' && key !== 'suggestion') {
            if (Array.isArray(value)) {
                details += `
                    <div class="finding-detail">
                        <span class="finding-detail-label">${key}</span>
                        <span class="finding-detail-value">${value.join(', ')}</span>
                    </div>
                `;
            } else if (typeof value === 'object') {
                continue;
            } else {
                details += `
                    <div class="finding-detail">
                        <span class="finding-detail-label">${key}</span>
                        <span class="finding-detail-value">${value}</span>
                    </div>
                `;
            }
        }
    }
    
    return `
        <div class="finding ${riskClass}">
            <div class="finding-header">
                <span class="finding-type">${result.type}</span>
                <span class="risk-badge ${riskClass}">${result.risk}</span>
            </div>
            ${details ? `<div class="finding-details">${details}</div>` : ''}
            ${result.suggestion ? `<div class="finding-suggestion"><strong>Recommendation:</strong> ${result.suggestion}</div>` : ''}
        </div>
    `;
}

function showError(message) {
    hideAllSections();
    errorText.textContent = message;
    errorSection.classList.remove('hidden');
}

function resetUI() {
    hideAllSections();
    inputSection.classList.remove('hidden');
    targetUrl.value = '';
    scanBtn.disabled = false;
    if (pollInterval) clearInterval(pollInterval);
}

function hideAllSections() {
    statusSection.classList.add('hidden');
    resultsSection.classList.add('hidden');
    errorSection.classList.add('hidden');
    inputSection.classList.remove('hidden');
}
