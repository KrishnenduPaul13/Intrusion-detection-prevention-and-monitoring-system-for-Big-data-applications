import React from 'react';

function AlertFeed({ alerts }) {
    const hasAlerts = alerts && alerts.length > 0;

    // Demo alerts when no real data
    const demoAlerts = [
        {
            alert_id: 'DEMO-001',
            attack_type: 'dos',
            source_ip: '192.168.1.15',
            dest_ip: '10.0.0.1',
            severity: 'MEDIUM',
            action: 'THROTTLE_CONNECTION',
            timestamp: new Date().toISOString(),
        },
        {
            alert_id: 'DEMO-002',
            attack_type: 'u2r',
            source_ip: '172.16.0.5',
            dest_ip: '10.0.0.2',
            severity: 'CRITICAL',
            action: 'BLOCK_IP',
            timestamp: new Date(Date.now() - 60000).toISOString(),
        },
        {
            alert_id: 'DEMO-003',
            attack_type: 'probe',
            source_ip: '192.168.1.30',
            dest_ip: '10.0.0.3',
            severity: 'LOW',
            action: 'THROTTLE_CONNECTION',
            timestamp: new Date(Date.now() - 120000).toISOString(),
        },
        {
            alert_id: 'DEMO-004',
            attack_type: 'r2l',
            source_ip: '10.0.0.45',
            dest_ip: '10.0.0.1',
            severity: 'HIGH',
            action: 'BLOCK_IP',
            timestamp: new Date(Date.now() - 180000).toISOString(),
        },
    ];

    const displayAlerts = hasAlerts ? alerts : demoAlerts;

    const formatTime = (ts) => {
        if (!ts) return '—';
        try {
            const d = new Date(ts);
            return d.toLocaleTimeString('en-US', { hour12: false });
        } catch {
            return ts;
        }
    };

    return (
        <div className="card">
            <div className="card-header">
                <span className="card-title">🚨 Alert Feed</span>
                <span className="card-title" style={{ fontSize: '11px', opacity: 0.6 }}>
                    {hasAlerts ? `${alerts.length} ALERTS` : 'DEMO'}
                </span>
            </div>
            <div className="alert-feed">
                {displayAlerts.length === 0 ? (
                    <div className="empty-state">
                        <div className="empty-state-icon">🛡️</div>
                        <div className="empty-state-text">No alerts detected — system secure</div>
                    </div>
                ) : (
                    displayAlerts.map((alert, idx) => (
                        <div className="alert-item" key={alert.alert_id || idx}>
                            <span className={`alert-severity ${alert.severity || 'MEDIUM'}`}>
                                {alert.severity || 'MEDIUM'}
                            </span>
                            <div className="alert-content">
                                <div className="alert-type">
                                    {alert.attack_type?.toUpperCase() || 'UNKNOWN'} Attack
                                </div>
                                <div className="alert-details">
                                    {alert.source_ip || '—'} → {alert.dest_ip || '—'}
                                </div>
                            </div>
                            <span className="alert-action">{alert.action || 'MONITOR'}</span>
                            <span className="alert-time">{formatTime(alert.timestamp)}</span>
                        </div>
                    ))
                )}
            </div>
        </div>
    );
}

export default AlertFeed;
