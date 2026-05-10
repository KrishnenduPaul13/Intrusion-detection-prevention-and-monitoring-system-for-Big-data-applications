import React from 'react';

function StatsCards({ stats }) {
    const cards = [
        {
            title: 'Total Packets',
            value: stats?.totalPackets ?? '—',
            color: 'cyan',
            icon: '📦',
        },
        {
            title: 'Total Attacks',
            value: stats?.totalAttacks ?? '—',
            color: 'red',
            icon: '⚠️',
        },
        {
            title: 'Normal Traffic',
            value: stats?.normalTraffic ?? '—',
            color: 'green',
            icon: '✅',
        },
        {
            title: 'Detection Rate',
            value: stats?.detectionAccuracy ? `${stats.detectionAccuracy}%` : '—',
            color: 'purple',
            icon: '🎯',
        },
    ];

    const formatNumber = (val) => {
        if (typeof val === 'number') {
            if (val >= 1_000_000) return `${(val / 1_000_000).toFixed(1)}M`;
            if (val >= 1_000) return `${(val / 1_000).toFixed(1)}K`;
            return val.toLocaleString();
        }
        return val;
    };

    return (
        <div className="dashboard-grid">
            {cards.map((card) => (
                <div key={card.title} className={`card stat-card ${card.color}`}>
                    <div className="card-header">
                        <span className="card-title">{card.title}</span>
                        <div className="card-icon">{card.icon}</div>
                    </div>
                    <div className="stat-value">{formatNumber(card.value)}</div>
                    <div className="stat-label">
                        {card.title === 'Detection Rate' ? 'ML Model Accuracy' : 'Processed packets'}
                    </div>
                </div>
            ))}
        </div>
    );
}

export default StatsCards;
