CREATE DATABASE IF NOT EXISTS phishguard_db;

USE phishguard_db;

CREATE TABLE IF NOT EXISTS scan_history (
    id INT(11) NOT NULL AUTO_INCREMENT,
    scan_type VARCHAR(50) NOT NULL,
    input_data TEXT NOT NULL,
    score INT NOT NULL,
    status VARCHAR(50) NOT NULL,
    reasons TEXT,
    scan_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id)
);
