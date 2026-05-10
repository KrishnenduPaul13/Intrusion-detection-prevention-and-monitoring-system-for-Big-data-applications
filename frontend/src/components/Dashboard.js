import React from 'react';
import './Dashboard.css';
import StatsCards from './StatsCards';
import TrafficChart from './TrafficChart';
import AttackPieChart from './AttackPieChart';
import AttackBarChart from './AttackBarChart';
import AlertFeed from './AlertFeed';

function Dashboard({ stats, alerts }) {
    return (
        <div className="dashboard">
            {/* Stats Cards Row */}
            <StatsCards stats={stats} />

            {/* Charts Row */}
            <div className="charts-grid">
                <TrafficChart timeline={stats?.timeline || []} />
                <AttackPieChart distribution={stats?.attackDistribution || {}} />
            </div>

            {/* Bottom Row */}
            <div className="bottom-grid">
                <AttackBarChart distribution={stats?.attackDistribution || {}} />
                <AlertFeed alerts={alerts} />
            </div>
        </div>
    );
}

export default Dashboard;
