-- Retain the most recently seen visitor identities across all devices.
CREATE INDEX visitor_retention_order ON visitor_totals(last_unix);
DELETE FROM visitor_totals WHERE rowid IN (
 SELECT rowid FROM visitor_totals ORDER BY last_unix DESC, rowid DESC LIMIT -1 OFFSET 65536
);
DELETE FROM visitor_checkpoints WHERE NOT EXISTS (
 SELECT 1 FROM visitor_totals t WHERE t.protocol=visitor_checkpoints.protocol
 AND t.device_id=visitor_checkpoints.device_id AND t.source_ip=visitor_checkpoints.source_ip
);
DELETE FROM visitor_checkpoints WHERE rowid NOT IN (
 SELECT max(rowid) FROM visitor_checkpoints GROUP BY protocol,device_id,source_ip
);
CREATE UNIQUE INDEX visitor_checkpoint_identity ON visitor_checkpoints(protocol,device_id,source_ip);
INSERT INTO metric_row_budgets SELECT 'visitor_totals', count(*), 65536 FROM visitor_totals;
CREATE TRIGGER visitor_budget_insert AFTER INSERT ON visitor_totals BEGIN
 UPDATE metric_row_budgets SET retained_rows=retained_rows+1 WHERE table_name='visitor_totals';
 DELETE FROM visitor_totals WHERE
 (SELECT retained_rows>max_rows FROM metric_row_budgets WHERE table_name='visitor_totals')
 AND rowid=(SELECT rowid FROM visitor_totals WHERE rowid<>NEW.rowid ORDER BY last_unix,rowid LIMIT 1);
END;
CREATE TRIGGER visitor_budget_delete AFTER DELETE ON visitor_totals BEGIN
 UPDATE metric_row_budgets SET retained_rows=retained_rows-1 WHERE table_name='visitor_totals';
 DELETE FROM visitor_checkpoints WHERE protocol=OLD.protocol AND device_id=OLD.device_id AND source_ip=OLD.source_ip;
END;
