# HDFS Storage Configuration

## ✅ Installed Version
Hadoop 3.4.3

## HDFS Path Structure

```
hdfs://localhost:9000/ids_logs/
├── traffic_logs/          # All network traffic
│   ├── batch_0.json
│   └── ...
├── attack_logs/           # Detected attacks only
│   └── ...
└── alerts/                # Alert records
    └── ...
```

## Setup Commands

### 1. Configure Hadoop

Edit the Hadoop config files:

```bash
# Find Hadoop config directory
echo $(brew --prefix hadoop)/libexec/etc/hadoop

# Edit core-site.xml
nano $(brew --prefix hadoop)/libexec/etc/hadoop/core-site.xml
```

Add inside `<configuration>`:
```xml
<property>
  <name>fs.defaultFS</name>
  <value>hdfs://localhost:9000</value>
</property>
```

Edit `hdfs-site.xml`:
```bash
nano $(brew --prefix hadoop)/libexec/etc/hadoop/hdfs-site.xml
```

Add inside `<configuration>`:
```xml
<property>
  <name>dfs.replication</name>
  <value>1</value>
</property>
```

### 2. Enable SSH (required for Hadoop)
```bash
# Enable Remote Login in System Preferences > General > Sharing
ssh-keygen -t rsa -P '' -f ~/.ssh/id_rsa 2>/dev/null
cat ~/.ssh/id_rsa.pub >> ~/.ssh/authorized_keys
chmod 0600 ~/.ssh/authorized_keys
ssh localhost   # test - should connect without password
```

### 3. Start HDFS
```bash
# Format namenode (first time only)
hdfs namenode -format

# Start HDFS
start-dfs.sh

# Verify — web UI at http://localhost:9870
hdfs dfs -ls /
```

### 4. Create IDS Directories
```bash
hdfs dfs -mkdir -p /ids_logs/traffic_logs
hdfs dfs -mkdir -p /ids_logs/attack_logs
hdfs dfs -mkdir -p /ids_logs/alerts
```

## Local Fallback

If HDFS is not running, the system automatically saves to `output/ids_logs/` locally.
Set environment variable:
```bash
export USE_LOCAL_STORAGE=true
```

## Verify Data
```bash
hdfs dfs -ls /ids_logs/
hdfs dfs -cat /ids_logs/traffic_logs/batch_0.json | head -5
```
