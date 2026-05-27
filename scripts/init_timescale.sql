-- TimescaleDB extension initialization
CREATE EXTENSION IF NOT EXISTS timescaledb;

-- Convert crash_events table to hypertable (time-series data)
-- This will be created by SQLAlchemy, then converted here
-- SELECT create_hypertable('crash_events', 'created_at', if_not_exists => true);

-- Convert coverage_data table to hypertable
-- SELECT create_hypertable('coverage_data', 'timestamp', if_not_exists => true);

-- Convert fuzz_stats table to hypertable
-- SELECT create_hypertable('fuzz_stats', 'timestamp', if_not_exists => true);
