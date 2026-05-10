import React from 'react';
import {
    Chart as ChartJS,
    CategoryScale,
    LinearScale,
    PointElement,
    LineElement,
    Filler,
    Tooltip,
    Legend,
} from 'chart.js';
import { Line } from 'react-chartjs-2';

ChartJS.register(CategoryScale, LinearScale, PointElement, LineElement, Filler, Tooltip, Legend);

function TrafficChart({ timeline }) {
    // Use demo data if no real data
    const hasData = timeline && timeline.length > 0;

    const demoTimeline = [
        { time: '00:00', total: 120, attacks: 8, normal: 112 },
        { time: '01:00', total: 95, attacks: 5, normal: 90 },
        { time: '02:00', total: 80, attacks: 3, normal: 77 },
        { time: '03:00', total: 65, attacks: 2, normal: 63 },
        { time: '04:00', total: 70, attacks: 4, normal: 66 },
        { time: '05:00', total: 90, attacks: 6, normal: 84 },
        { time: '06:00', total: 150, attacks: 12, normal: 138 },
        { time: '07:00', total: 220, attacks: 18, normal: 202 },
        { time: '08:00', total: 310, attacks: 25, normal: 285 },
        { time: '09:00', total: 380, attacks: 32, normal: 348 },
        { time: '10:00', total: 420, attacks: 28, normal: 392 },
        { time: '11:00', total: 395, attacks: 22, normal: 373 },
        { time: '12:00', total: 350, attacks: 15, normal: 335 },
    ];

    const data = hasData ? timeline : demoTimeline;
    const labels = data.map((d) =>
        d.time.includes('T') ? d.time.slice(11, 16) : d.time
    );

    const chartData = {
        labels,
        datasets: [
            {
                label: 'Total Traffic',
                data: data.map((d) => d.total),
                borderColor: '#00d4ff',
                backgroundColor: 'rgba(0, 212, 255, 0.08)',
                fill: true,
                tension: 0.4,
                pointRadius: 3,
                pointHoverRadius: 6,
                pointBackgroundColor: '#00d4ff',
                borderWidth: 2,
            },
            {
                label: 'Attacks',
                data: data.map((d) => d.attacks),
                borderColor: '#ef4444',
                backgroundColor: 'rgba(239, 68, 68, 0.08)',
                fill: true,
                tension: 0.4,
                pointRadius: 3,
                pointHoverRadius: 6,
                pointBackgroundColor: '#ef4444',
                borderWidth: 2,
            },
            {
                label: 'Normal',
                data: data.map((d) => d.normal),
                borderColor: '#10b981',
                backgroundColor: 'rgba(16, 185, 129, 0.05)',
                fill: true,
                tension: 0.4,
                pointRadius: 2,
                pointHoverRadius: 5,
                pointBackgroundColor: '#10b981',
                borderWidth: 1.5,
            },
        ],
    };

    const options = {
        responsive: true,
        maintainAspectRatio: false,
        interaction: { mode: 'index', intersect: false },
        plugins: {
            legend: {
                position: 'top',
                labels: {
                    color: '#94a3b8',
                    font: { family: "'Inter', sans-serif", size: 12 },
                    usePointStyle: true,
                    pointStyle: 'circle',
                    padding: 20,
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
            },
        },
        scales: {
            x: {
                grid: { color: 'rgba(255,255,255,0.04)', drawBorder: false },
                ticks: { color: '#64748b', font: { family: "'JetBrains Mono', monospace", size: 11 } },
            },
            y: {
                grid: { color: 'rgba(255,255,255,0.04)', drawBorder: false },
                ticks: { color: '#64748b', font: { family: "'JetBrains Mono', monospace", size: 11 } },
            },
        },
    };

    return (
        <div className="card chart-card">
            <div className="card-header">
                <span className="card-title">Traffic Volume</span>
                <span className="card-title" style={{ fontSize: '11px', opacity: 0.6 }}>
                    {hasData ? 'LIVE' : 'DEMO DATA'}
                </span>
            </div>
            <div className="chart-container">
                <Line data={chartData} options={options} />
            </div>
        </div>
    );
}

export default TrafficChart;
