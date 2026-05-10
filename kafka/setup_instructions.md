# Kafka Infrastructure Setup

## ✅ Installed Version
Kafka 4.2.0 (KRaft mode — no Zookeeper needed)

## Starting Kafka

Kafka 4.x uses KRaft mode by default — **no separate Zookeeper required**.

### Option 1: Homebrew Service (recommended)
```bash
# Start Kafka as background service
brew services start kafka

# Stop Kafka
brew services stop kafka

# Check status
brew services list | grep kafka
```

### Option 2: Manual Start
```bash
/opt/homebrew/opt/kafka/bin/kafka-server-start /opt/homebrew/etc/kafka/server.properties
```

## Creating the Topic

```bash
# Create the network_logs topic
kafka-topics --create --topic network_logs \
  --bootstrap-server localhost:9092 \
  --partitions 3 \
  --replication-factor 1

# Verify topic was created
kafka-topics --list --bootstrap-server localhost:9092

# Describe topic details
kafka-topics --describe --topic network_logs --bootstrap-server localhost:9092
```

## Testing (Optional)

```bash
# In one terminal — start a consumer
kafka-console-consumer --topic network_logs \
  --bootstrap-server localhost:9092 \
  --from-beginning

# In another terminal — send a test message
echo '{"test": "hello"}' | kafka-console-producer \
  --topic network_logs \
  --bootstrap-server localhost:9092
```

## Running the IDS Producer

```bash
cd kafka
python producer.py --dataset /path/to/kddcup.csv --limit 1000
```

## Python Dependency
```bash
pip install kafka-python-ng
```

## Troubleshooting
- **Connection refused**: Make sure Kafka is running (`brew services start kafka`)
- **Topic already exists**: Safe to ignore, or use `--if-not-exists` flag
- **Port conflict**: Check if port 9092 is in use: `lsof -i :9092`
