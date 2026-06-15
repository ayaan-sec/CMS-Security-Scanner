#!/usr/bin/env python3
"""
Flask Web UI for CMS Security Scanner
"""

from flask import Flask, render_template, request, jsonify
from cms_scanner import CMSScanner, RiskLevel
import json
import threading

app = Flask(__name__)
app.config['JSON_SORT_KEYS'] = False

# Store scan results
scan_results = {
    'status': 'idle',
    'results': [],
    'target': ''
}

@app.route('/')
def index():
    """Main page"""
    return render_template('index.html')

@app.route('/api/scan', methods=['POST'])
def api_scan():
    """API endpoint to start scan"""
    data = request.get_json()
    target = data.get('target', '').strip()
    
    if not target:
        return jsonify({'error': 'Target URL is required'}), 400
    
    if not target.startswith(('http://', 'https://')):
        target = 'http://' + target
    
    # Run scan in background
    def run_scan_bg():
        global scan_results
        try:
            scan_results['status'] = 'scanning'
            scan_results['target'] = target
            
            scanner = CMSScanner(target)
            results = scanner.run_scan()
            
            # Sort by risk level
            risk_order = {RiskLevel.CRITICAL: 0, RiskLevel.HIGH: 1, RiskLevel.MEDIUM: 2, RiskLevel.LOW: 3, RiskLevel.INFO: 4}
            sorted_results = sorted(results, key=lambda x: risk_order.get(x.get('risk'), 5))
            
            scan_results['results'] = sorted_results
            scan_results['status'] = 'complete'
        except Exception as e:
            scan_results['status'] = 'error'
            scan_results['error'] = str(e)
    
    thread = threading.Thread(target=run_scan_bg)
    thread.start()
    
    return jsonify({'status': 'scanning', 'message': 'Scan started'})

@app.route('/api/status', methods=['GET'])
def api_status():
    """Get scan status"""
    return jsonify(scan_results)

@app.route('/api/results', methods=['GET'])
def api_results():
    """Get scan results"""
    return jsonify(scan_results)

if __name__ == '__main__':
    app.run(debug=True, host='127.0.0.1', port=5000)
