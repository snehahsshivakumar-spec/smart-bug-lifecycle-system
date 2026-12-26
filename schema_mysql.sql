-- SBL schema compatible with the current SQLite database.
-- Safe to run against a NEW/EMPTY sbl_system database; does not drop data.
CREATE DATABASE IF NOT EXISTS sbl_system CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE sbl_system;

CREATE TABLE IF NOT EXISTS users (
 id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
 username VARCHAR(80) NOT NULL UNIQUE,
 email VARCHAR(120) NOT NULL UNIQUE,
 password_hash VARCHAR(255) NOT NULL,
 role VARCHAR(30) NOT NULL DEFAULT 'Tester',
 created_at DATETIME DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS projects (
 id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
 name VARCHAR(150) NOT NULL,
 description TEXT,
 created_by INT NULL,
 created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
 CONSTRAINT fk_projects_created_by FOREIGN KEY (created_by) REFERENCES users(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS project_members (
 id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
 project_id INT NOT NULL,
 user_id INT NOT NULL,
 project_role VARCHAR(50),
 UNIQUE KEY uq_project_member (project_id, user_id),
 FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
 FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS bugs (
 id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
 project_id INT NOT NULL,
 title VARCHAR(255) NOT NULL,
 description TEXT,
 reproduction_steps TEXT,
 severity VARCHAR(30) DEFAULT 'Medium',
 priority VARCHAR(30) DEFAULT 'Medium',
 status VARCHAR(30) DEFAULT 'New',
 reported_by INT NULL,
 assigned_to INT NULL,
 attachment_path VARCHAR(255),
 created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
 updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
 assigned_tester INT NULL,
 reopen_count INT DEFAULT 0,
 FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
 FOREIGN KEY (reported_by) REFERENCES users(id),
 FOREIGN KEY (assigned_to) REFERENCES users(id),
 FOREIGN KEY (assigned_tester) REFERENCES users(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS bug_comments (
 id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
 bug_id INT NOT NULL, user_id INT NOT NULL, comment TEXT NOT NULL,
 created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY (bug_id) REFERENCES bugs(id) ON DELETE CASCADE,
 FOREIGN KEY (user_id) REFERENCES users(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS bug_activity (
 id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
 bug_id INT NOT NULL, user_id INT NULL, action TEXT NOT NULL,
 created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY (bug_id) REFERENCES bugs(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS root_cause_analysis (
 id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
 bug_id INT NOT NULL, category VARCHAR(100) NOT NULL, root_cause TEXT NOT NULL,
 preventive_action TEXT, technical_recommendation TEXT, created_by INT NULL,
 created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY (bug_id) REFERENCES bugs(id) ON DELETE CASCADE,
 FOREIGN KEY (created_by) REFERENCES users(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS knowledge_base (
 id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
 bug_id INT NULL, title VARCHAR(255) NOT NULL, problem_summary TEXT,
 solution TEXT NOT NULL, tags TEXT, created_by INT NULL,
 created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY (bug_id) REFERENCES bugs(id) ON DELETE SET NULL,
 FOREIGN KEY (created_by) REFERENCES users(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS releases (
 id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
 project_id INT NOT NULL, version_number VARCHAR(50) NOT NULL,
 release_type VARCHAR(30) DEFAULT 'Minor', release_notes TEXT,
 status VARCHAR(30) DEFAULT 'Planned', released_at DATETIME NULL,
 created_by INT NULL, created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
 FOREIGN KEY (created_by) REFERENCES users(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS release_bugs (
 id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
 release_id INT NOT NULL, bug_id INT NOT NULL,
 UNIQUE KEY uq_release_bug (release_id, bug_id),
 FOREIGN KEY (release_id) REFERENCES releases(id) ON DELETE CASCADE,
 FOREIGN KEY (bug_id) REFERENCES bugs(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS deployments (
 id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
 release_id INT NOT NULL, environment VARCHAR(30) DEFAULT 'Staging',
 deployed_by INT NULL, verification_token VARCHAR(255) UNIQUE,
 verified BOOLEAN DEFAULT FALSE, verification_notes TEXT,
 deployed_at DATETIME DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY (release_id) REFERENCES releases(id) ON DELETE CASCADE,
 FOREIGN KEY (deployed_by) REFERENCES users(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS project_scans (
 id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
 project_id INT NOT NULL, filename VARCHAR(255), stored_name VARCHAR(255),
 files_scanned INT DEFAULT 0, findings_count INT DEFAULT 0, bugs_created INT DEFAULT 0,
 created_by INT NULL, created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
 FOREIGN KEY (created_by) REFERENCES users(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS notifications (
 id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
 user_id INT NOT NULL, message TEXT NOT NULL, link TEXT,
 is_read BOOLEAN DEFAULT FALSE, created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;
