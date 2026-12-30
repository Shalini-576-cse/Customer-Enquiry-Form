-- Least-privilege MySQL application user template.
-- Run as a MySQL admin user after replacing REPLACE_WITH_STRONG_PASSWORD.
-- The application should NEVER run with root privileges in normal operation.

CREATE USER IF NOT EXISTS 'studio_app'@'127.0.0.1'
  IDENTIFIED BY 'REPLACE_WITH_STRONG_PASSWORD';

CREATE USER IF NOT EXISTS 'studio_app'@'localhost'
  IDENTIFIED BY 'REPLACE_WITH_STRONG_PASSWORD';

-- Grant only data manipulation permissions required by the Flask application.
-- No DROP, ALTER, CREATE, GRANT, SUPER, FILE, or access to other databases.
GRANT SELECT, INSERT, UPDATE, DELETE
  ON interior_studio_enquiries.*
  TO 'studio_app'@'127.0.0.1';

GRANT SELECT, INSERT, UPDATE, DELETE
  ON interior_studio_enquiries.*
  TO 'studio_app'@'localhost';

FLUSH PRIVILEGES;
