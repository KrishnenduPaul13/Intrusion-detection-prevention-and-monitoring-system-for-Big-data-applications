import React from 'react';
import {
    Chart as ChartJS,
    CategoryScale,
    LinearScale,
    BarElement,
    Tooltip,
    Legend,
} from 'chart.js';
import { Bar } from 'react-chartjs-2';

ChartJS.register(CategoryScale, LinearScale, BarElement, Tooltip, Legend);

function AttackBarChart({ distribution }) {
    const hasData = distribution && Object.keys(distribution).length > 0;

    const demoDistribution = {
        Generic: 85,
        Exploits: 42,
        Fuzzers: 28,
        DoS: 18,
        Reconnaissance: 15,
        Backdoors: 6,
        Analysis: 4,
        Shellcode: 3,
    };

    const dist = hasData ? distribution : demoDistribution;
    const labels = Object.keys(dist).map((l) => l.toUpperCase());
    const values = Object.values(dist);

    const colorMap = {
        Generic: { bg: 'rgba(99, 102, 241, 0.7)', border: '#6366f1' },
        Exploits: { bg: 'rgba(239, 68, 68, 0.7)', border: '#ef4444' },
        DoS: { bg: 'rgba(245, 158, 11, 0.7)', border: '#f59e0b' },
        Fuzzers: { bg: 'rgba(6, 182, 212, 0.7)', border: '#06b6d4' },
        Reconnaissance: { bg: 'rgba(139, 92, 246, 0.7)', border: '#8b5cf6' },
        Backdoors: { bg: 'rgba(236, 72, 153, 0.7)', border: '#ec4899' },
        Analysis: { bg: 'rgba(20, 184, 166, 0.7)', border: '#14b8a6' },
        Shellcode: { bg: 'rgba(249, 115, 22, 0.7)', border: '#f97316' },
        Worms: { bg: 'rgba(132, 204, 22, 0.7)', border: '#84cc16' },
    };

    const fallback = { bg: 'rgba(100,100,100,0.7)', border: '#666' };
    const keys = Object.keys(dist);

    const chartData = {
        labels,
        datasets: [
            {
                label: 'Attacks Detected',
                data: values,
                backgroundColor: keys.map((k) => (colorMap[k] || fallback).bg),
                borderColor: keys.map((k) => (colorMap[k] || fallback).border),
                borderWidth: 2,
                borderRadius: 8,
                borderSkipped: false,
                barPercentage: 0.6,
            },
        ],
    };

    const options = {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
            legend: {
                display: false,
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
                grid: { display: false },
                ticks: {
                    color: '#94a3b8',
                    font: { family: "'JetBrains Mono', monospace", size: 12, weight: 600 },
                },
            },
            y: {
                grid: { color: 'rgba(255,255,255,0.04)', drawBorder: false },
                ticks: {
                    color: '#64748b',
                    font: { family: "'JetBrains Mono', monospace", size: 11 },
                },
            },
        },
    };

    return (
        <div className="card chart-card">
            <div className="card-header">
                <span className="card-title">Attack Distribution</span>
                <span className="card-title" style={{ fontSize: '11px', opacity: 0.6 }}>
                    {hasData ? 'LIVE' : 'DEMO'}
                </span>
            </div>
            <div className="chart-container">
                <Bar data={chartData} options={options} />
            </div>
        </div>
    );
}

export default AttackBarChart;
