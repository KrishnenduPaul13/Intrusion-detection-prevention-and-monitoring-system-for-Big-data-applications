import React from 'react';
import {
    Chart as ChartJS,
    ArcElement,
    Tooltip,
    Legend,
} from 'chart.js';
import { Doughnut } from 'react-chartjs-2';

ChartJS.register(ArcElement, Tooltip, Legend);

function AttackPieChart({ distribution }) {
    const hasData = distribution && Object.keys(distribution).length > 0;

    const demoDistribution = {
        Generic: 85,
        Exploits: 42,
        DoS: 18,
        Fuzzers: 28,
        Reconnaissance: 15,
        Backdoors: 6,
        Analysis: 4,
        Shellcode: 3,
        Worms: 1,
    };

    const dist = hasData ? distribution : demoDistribution;
    const labels = Object.keys(dist);
    const values = Object.values(dist);

    const colorMap = {
        Generic: '#6366f1',
        Exploits: '#ef4444',
        DoS: '#f59e0b',
        Fuzzers: '#06b6d4',
        Reconnaissance: '#8b5cf6',
        Backdoors: '#ec4899',
        Analysis: '#14b8a6',
        Shellcode: '#f97316',
        Worms: '#84cc16',
        Normal: '#10b981',
    };

    const bgColorMap = {
        Generic: 'rgba(99, 102, 241, 0.85)',
        Exploits: 'rgba(239, 68, 68, 0.85)',
        DoS: 'rgba(245, 158, 11, 0.85)',
        Fuzzers: 'rgba(6, 182, 212, 0.85)',
        Reconnaissance: 'rgba(139, 92, 246, 0.85)',
        Backdoors: 'rgba(236, 72, 153, 0.85)',
        Analysis: 'rgba(20, 184, 166, 0.85)',
        Shellcode: 'rgba(249, 115, 22, 0.85)',
        Worms: 'rgba(132, 204, 22, 0.85)',
        Normal: 'rgba(16, 185, 129, 0.85)',
    };

    const chartData = {
        labels: labels.map((l) => l.toUpperCase()),
        datasets: [
            {
                data: values,
                backgroundColor: labels.map((l) => bgColorMap[l] || 'rgba(100,100,100,0.8)'),
                borderColor: labels.map((l) => colorMap[l] || '#666'),
                borderWidth: 2,
                hoverOffset: 8,
            },
        ],
    };

    const options = {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '60%',
        plugins: {
            legend: {
                position: 'bottom',
                labels: {
                    color: '#94a3b8',
                    font: { family: "'Inter', sans-serif", size: 12 },
                    usePointStyle: true,
                    pointStyle: 'circle',
                    padding: 16,
                },
            },
            tooltip: {
                backgroundColor: '#1a1f2e',
                titleColor: '#f1f5f9',
                bodyColor: '#94a3b8',
                borderColor: 'rgba(255,255,255,0.1)',
                borderWidth: 1,
                cornerRadius: 8,
                padding: 12,
                callbacks: {
                    label: (ctx) => {
                        const total = ctx.dataset.data.reduce((a, b) => a + b, 0);
                        const pct = ((ctx.raw / total) * 100).toFixed(1);
                        return ` ${ctx.label}: ${ctx.raw.toLocaleString()} (${pct}%)`;
                    },
                },
            },
        },
    };

    // Center text plugin
    const centerTextPlugin = {
        id: 'centerText',
        beforeDraw: (chart) => {
            const { ctx, width, height } = chart;
            const total = chart.data.datasets[0].data.reduce((a, b) => a + b, 0);
            ctx.save();
            ctx.font = "bold 24px 'JetBrains Mono', monospace";
            ctx.fillStyle = '#f1f5f9';
            ctx.textAlign = 'center';
            ctx.textBaseline = 'middle';
            ctx.fillText(total.toLocaleString(), width / 2, height / 2 - 8);
            ctx.font = "12px 'Inter', sans-serif";
            ctx.fillStyle = '#64748b';
            ctx.fillText('ATTACKS', width / 2, height / 2 + 14);
            ctx.restore();
        },
    };

    return (
        <div className="card chart-card">
            <div className="card-header">
                <span className="card-title">Attack Types</span>
                <span className="card-title" style={{ fontSize: '11px', opacity: 0.6 }}>
                    {hasData ? 'LIVE' : 'DEMO'}
                </span>
            </div>
            <div className="chart-container">
                <Doughnut data={chartData} options={options} plugins={[centerTextPlugin]} />
            </div>
        </div>
    );
}

export default AttackPieChart;
