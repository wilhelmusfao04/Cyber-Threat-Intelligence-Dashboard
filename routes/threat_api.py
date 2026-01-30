"""
Threat Intelligence API Routes
Provides endpoints for the Cyber Threat Dashboard
"""

from flask import Blueprint, jsonify, request, current_app
from flask_login import login_required
from services.threat_intelligence import get_threat_intel_service

threat_api = Blueprint('threat_api', __name__, url_prefix='/api/threats')


def get_api_config():
    """Get API configuration from Flask app config"""
    return {
        'ABUSEIPDB_API_KEY': current_app.config.get('ABUSEIPDB_API_KEY'),
        'VIRUSTOTAL_API_KEY': current_app.config.get('VIRUSTOTAL_API_KEY'),
        'ALIENVAULT_OTX_API_KEY': current_app.config.get('ALIENVAULT_OTX_API_KEY'),
        'SHODAN_API_KEY': current_app.config.get('SHODAN_API_KEY'),
        'GREYNOISE_API_KEY': current_app.config.get('GREYNOISE_API_KEY'),
        'XFORCE_API_KEY': current_app.config.get('XFORCE_API_KEY'),
        'XFORCE_API_PASSWORD': current_app.config.get('XFORCE_API_PASSWORD'),
        'MISP_URL': current_app.config.get('MISP_URL'),
        'MISP_API_KEY': current_app.config.get('MISP_API_KEY'),
        'NVD_API_KEY': current_app.config.get('NVD_API_KEY'),
    }


@threat_api.route('/dashboard', methods=['GET'])
@login_required
def get_dashboard_data():
    """
    Get aggregated dashboard data from all threat intelligence sources
    """
    try:
        service = get_threat_intel_service(get_api_config())
        data = service.get_dashboard_data()
        return jsonify({
            'success': True,
            'data': data
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@threat_api.route('/abuseipdb', methods=['GET'])
@login_required
def get_abuseipdb():
    """
    Get data from AbuseIPDB
    Query params: ip (optional)
    """
    try:
        ip = request.args.get('ip')
        service = get_threat_intel_service(get_api_config())
        data = service.get_abuseipdb_data(ip)
        return jsonify({
            'success': True,
            'data': data
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@threat_api.route('/virustotal', methods=['GET'])
@login_required
def get_virustotal():
    """
    Get data from VirusTotal
    Query params: resource (optional), type (ip/domain/file/url)
    """
    try:
        resource = request.args.get('resource')
        resource_type = request.args.get('type', 'ip')
        service = get_threat_intel_service(get_api_config())
        data = service.get_virustotal_data(resource, resource_type)
        return jsonify({
            'success': True,
            'data': data
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@threat_api.route('/alienvault', methods=['GET'])
@login_required
def get_alienvault():
    """
    Get data from AlienVault OTX
    Query params: indicator (optional), type (IPv4/domain/hostname)
    """
    try:
        indicator = request.args.get('indicator')
        indicator_type = request.args.get('type', 'IPv4')
        service = get_threat_intel_service(get_api_config())
        data = service.get_alienvault_otx_data(indicator, indicator_type)
        return jsonify({
            'success': True,
            'data': data
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@threat_api.route('/shodan', methods=['GET'])
@login_required
def get_shodan():
    """
    Get data from Shodan
    Query params: query (optional), ip (optional)
    """
    try:
        query = request.args.get('query')
        ip = request.args.get('ip')
        service = get_threat_intel_service(get_api_config())
        data = service.get_shodan_data(query, ip)
        return jsonify({
            'success': True,
            'data': data
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@threat_api.route('/greynoise', methods=['GET'])
@login_required
def get_greynoise():
    """
    Get data from GreyNoise
    Query params: ip (optional)
    """
    try:
        ip = request.args.get('ip')
        service = get_threat_intel_service(get_api_config())
        data = service.get_greynoise_data(ip)
        return jsonify({
            'success': True,
            'data': data
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@threat_api.route('/xforce', methods=['GET'])
@login_required
def get_xforce():
    """
    Get data from IBM X-Force
    Query params: indicator (optional), type (ip/url/malware)
    """
    try:
        indicator = request.args.get('indicator')
        indicator_type = request.args.get('type', 'ip')
        service = get_threat_intel_service(get_api_config())
        data = service.get_xforce_data(indicator, indicator_type)
        return jsonify({
            'success': True,
            'data': data
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@threat_api.route('/misp', methods=['GET'])
@login_required
def get_misp():
    """
    Get data from MISP
    Query params: event_id (optional)
    """
    try:
        event_id = request.args.get('event_id')
        service = get_threat_intel_service(get_api_config())
        data = service.get_misp_data(event_id)
        return jsonify({
            'success': True,
            'data': data
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@threat_api.route('/nvd', methods=['GET'])
@login_required
def get_nvd():
    """
    Get data from NIST NVD
    Query params: cve_id (optional), keyword (optional)
    """
    try:
        cve_id = request.args.get('cve_id')
        keyword = request.args.get('keyword')
        service = get_threat_intel_service(get_api_config())
        data = service.get_nvd_data(cve_id, keyword)
        return jsonify({
            'success': True,
            'data': data
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@threat_api.route('/check-ip/<ip>', methods=['GET'])
@login_required
def check_ip_reputation(ip):
    """
    Check IP reputation across all sources
    """
    try:
        service = get_threat_intel_service(get_api_config())
        
        results = {
            'ip': ip,
            'timestamp': service.get_abuseipdb_data(ip)['timestamp'],
            'sources': {}
        }
        
        # AbuseIPDB
        abuseipdb = service.get_abuseipdb_data(ip)
        results['sources']['abuseipdb'] = {
            'status': abuseipdb['status'],
            'data': abuseipdb.get('data', {})
        }
        
        # VirusTotal
        virustotal = service.get_virustotal_data(ip, 'ip')
        results['sources']['virustotal'] = {
            'status': virustotal['status'],
            'data': virustotal.get('data', {})
        }
        
        # GreyNoise
        greynoise = service.get_greynoise_data(ip)
        results['sources']['greynoise'] = {
            'status': greynoise['status'],
            'data': greynoise.get('data', {})
        }
        
        # AlienVault OTX
        alienvault = service.get_alienvault_otx_data(ip, 'IPv4')
        results['sources']['alienvault'] = {
            'status': alienvault['status'],
            'data': alienvault.get('data', {})
        }
        
        # Calculate overall risk score
        risk_score = 0
        risk_factors = []
        
        if abuseipdb['status'] == 'success' and abuseipdb.get('data'):
            abuse_score = abuseipdb['data'].get('abuseConfidenceScore', 0)
            if abuse_score > 50:
                risk_score += 30
                risk_factors.append(f'AbuseIPDB confidence: {abuse_score}%')
        
        results['risk_assessment'] = {
            'score': min(risk_score, 100),
            'level': 'Critical' if risk_score >= 75 else 'High' if risk_score >= 50 else 'Medium' if risk_score >= 25 else 'Low',
            'factors': risk_factors
        }
        
        return jsonify({
            'success': True,
            'data': results
        })
        
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@threat_api.route('/status', methods=['GET'])
@login_required
def get_api_status():
    """
    Get status of all threat intelligence API connections
    """
    config = get_api_config()
    
    status = {
        'abuseipdb': {
            'configured': bool(config.get('ABUSEIPDB_API_KEY')),
            'url': 'https://api.abuseipdb.com/api/v2/'
        },
        'virustotal': {
            'configured': bool(config.get('VIRUSTOTAL_API_KEY')),
            'url': 'https://www.virustotal.com/api/v3/'
        },
        'alienvault_otx': {
            'configured': bool(config.get('ALIENVAULT_OTX_API_KEY')),
            'url': 'https://otx.alienvault.com/api/v1/'
        },
        'shodan': {
            'configured': bool(config.get('SHODAN_API_KEY')),
            'url': 'https://api.shodan.io/'
        },
        'greynoise': {
            'configured': bool(config.get('GREYNOISE_API_KEY')),
            'url': 'https://api.greynoise.io/v3/'
        },
        'xforce': {
            'configured': bool(config.get('XFORCE_API_KEY') and config.get('XFORCE_API_PASSWORD')),
            'url': 'https://api.xforce.ibmcloud.com/'
        },
        'misp': {
            'configured': bool(config.get('MISP_URL') and config.get('MISP_API_KEY')),
            'url': config.get('MISP_URL', 'Not configured')
        },
        'nvd': {
            'configured': True,  # NVD works without API key (rate limited)
            'url': 'https://services.nvd.nist.gov/rest/json/cves/2.0'
        }
    }
    
    return jsonify({
        'success': True,
        'data': status
    })
