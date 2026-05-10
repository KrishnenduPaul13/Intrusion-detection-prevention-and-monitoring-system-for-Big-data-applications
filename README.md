# 🛡️ Real-Time Intrusion Detection System (IDS)

A production-style research prototype that detects malicious network traffic in real-time using **Machine Learning**, **Apache Kafka**, **Apache Spark**, and a **React Dashboard**.

## Architecture

```
KDD Cup Dataset
     ↓
Python Log Simulator → Kafka Producer
     ↓
Kafka Topic (network_logs)
     ↓
Spark Structured Streaming → ML Model Prediction
     ↓
Supabase (PostgreSQL) + HDFS / Local Storage
     ↓
Node.js Backend API (Express + Socket.io)
     ↓
React Dashboard (Chart.js + WebSocket)
     ↓
Real-time Alerts
```

## Tech Stack

| Layer        | Technology                          |
|-------------|--------------------------------------|
| ML          | Python, Scikit-Learn, Pandas, Joblib |
| Streaming   | Apache Kafka, kafka-python           |
| Processing  | Apache Spark, PySpark                |
| Storage     | Supabase (PostgreSQL), HDFS          |
| Backend     | Node.js, Express, Socket.io          |
| Frontend    | React, Chart.js, Socket.io-client    |
| Container   | Docker, Docker Compose               |

## Project Structure

```
big_data/
├── ml/                           # Machine Learning
│   ├── train_model.py            # Train RF + DT models
│   ├── evaluate_model.py         # Evaluation metrics
│   └── requirements.txt
├── kafka/                        # Kafka Producer
│   ├── producer.py               # Traffic simulator
│   └── setup_instructions.md
├── spark/                        # Spark Streaming
│   ├── streaming_detection.py    # Real-time detection
│   └── requirements.txt
├── alerts/                       # Alert System
│   └── alert_system.py           # Alerts + firewall sim
├── storage/
│   └── hdfs_config.md
├── backend/                      # Node.js API
│   ├── server.js
│   ├── config/db.js              # Supabase client
│   ├── routes/                   # API endpoints
│   ├── supabase_schema.sql       # Database schema
│   └── Dockerfile
├── frontend/                     # React Dashboard
│   ├── src/
│   │   ├── App.js
│   │   ├── components/           # Dashboard components
│   │   └── services/api.js       # API + WebSocket
│   └── Dockerfile
├── docker-compose.yml
└── README.md
```

---

## Setup & Installation

### Prerequisites
- Python 3.8+
- Node.js 18+
- Apache Kafka 3.x (or Docker)
- Apache Spark 3.4+ (for streaming)
- Supabase account (free tier works)

### 1. Supabase Setup

1. Create a project at [supabase.com](https://supabase.com)
2. Go to **SQL Editor** and run the contents of `backend/supabase_schema.sql`
3. Copy your project URL and anon key from **Settings → API**

### 2. ML Model Training

```bash
cd ml
pip install -r requirements.txt
python train_model.py --dataset /path/to/kddcup.data.csv
```

The trained model will be saved in `ml/models/`.

### 3. Kafka Setup

**Docker (Recommended for Windows):**
```powershell
docker-compose up zookeeper kafka -d
```
*(Wait a few seconds for them to start, then create the topic:)*
```powershell
docker exec -it ids-kafka kafka-topics --create --topic network_logs --bootstrap-server localhost:9092 --partitions 3 --replication-factor 1
```

### 4. Backend API

```powershell
cd backend
Copy-Item .env.example .env
# Edit .env with your Supabase credentials
npm install
npm run dev
```

Server starts at `http://localhost:5000`

### 5. Frontend Dashboard

```bash
cd frontend
npm install
npm start
```

Dashboard opens at `http://localhost:3000`

### 6. Start Traffic Simulation

```bash
cd kafka
pip install kafka-python pandas
python producer.py --dataset /path/to/kddcup.data.csv --limit 1000
```

### 7. Start Spark Streaming (Optional — for full pipeline)

```powershell
cd spark
pip install -r requirements.txt

$env:SUPABASE_URL="https://your-project.supabase.co"
$env:SUPABASE_KEY="your-anon-key"

spark-submit --packages org.apache.spark:spark-sql-kafka-0-10_2.12:3.4.0 streaming_detection.py
```

---

## API Endpoints

| Endpoint              | Method | Description              |
|-----------------------|--------|--------------------------|
| `/api/health`         | GET    | Health check             |
| `/api/traffic`        | GET    | Traffic logs (paginated) |
| `/api/traffic/recent` | GET    | Recent traffic logs      |
| `/api/attacks`        | GET    | Attack logs (paginated)  |
| `/api/attacks/types`  | GET    | Attack type distribution |
| `/api/attacks/recent` | GET    | Recent attacks           |
| `/api/alerts`         | GET    | Alerts (paginated)       |
| `/api/alerts/recent`  | GET    | Recent alerts            |
| `/api/alerts/new`     | POST   | Create alert + broadcast |
| `/api/stats`          | GET    | Dashboard statistics     |

## WebSocket Events

| Event              | Direction        | Description                  |
|-------------------|------------------|------------------------------|
| `attack_detected` | Server → Client  | Real-time attack notification|

---

## ML Model Details

- **Algorithms**: Random Forest (primary), Decision Tree (secondary)
- **Dataset**: KDD Cup 1999 (network intrusion detection)
- **Classes**: `normal`, `dos`, `probe`, `r2l`, `u2r`
- **Features**: 41 network traffic features
- **Evaluation**: Accuracy, Precision, Recall, F1-Score, Confusion Matrix

## Alert System

When an attack is detected:
1. **Log** → Written to `alerts/alerts.log`
2. **Database** → Saved to Supabase `alerts` table
3. **Notify** → POST to backend API → WebSocket broadcast
4. **Firewall** → Simulated `BLOCK_IP` or `THROTTLE_CONNECTION`

| Severity  | Attack Types | Action              |
|-----------|-------------|----------------------|
| CRITICAL  | U2R         | BLOCK_IP             |
| HIGH      | R2L         | BLOCK_IP             |
| MEDIUM    | DoS         | THROTTLE_CONNECTION  |
| LOW       | Probe       | THROTTLE_CONNECTION  |

---

## Running with Docker

```powershell
# Set Supabase credentials
$env:SUPABASE_URL="https://your-project.supabase.co"
$env:SUPABASE_KEY="your-anon-key"

# Start all services
docker-compose up --build
```

## License

MIT — built as a research prototype for academic purposes.
