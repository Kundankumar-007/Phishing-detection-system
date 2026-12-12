import os
from pathlib import Path

import mysql.connector
from mysql.connector import Error as MySQLError


class DatabaseUnavailable(Exception):
    pass


def _connection_error_message(error):
    error_code = getattr(error, "errno", None)
    if error_code == 1045:
        return "MySQL rejected the username or password. Enter valid credentials in Database Settings."
    if error_code == 1049:
        return "The configured MySQL database does not exist. Create it using phishguard_db.sql."
    if error_code == 2003:
        return "Cannot reach the MySQL server. Start MySQL and check the host and port."
    if error_code == 2005:
        return "The MySQL host could not be resolved. Check the configured host."
    if error_code == 1146:
        return "The scan_history table is missing. Run phishguard_db.sql on the configured database."
    return "Could not connect to MySQL. Check the server and database settings."


DATABASE_ENV_KEYS = (
    "PHISHGUARD_DB_HOST",
    "PHISHGUARD_DB_PORT",
    "PHISHGUARD_DB_USER",
    "PHISHGUARD_DB_PASSWORD",
    "PHISHGUARD_DB_NAME",
)


def _load_dotenv():
    env_path = Path(__file__).resolve().parent / ".env"
    if not env_path.exists():
        return

    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip("\"'")
        if key in DATABASE_ENV_KEYS and key not in os.environ:
            os.environ[key] = value


_load_dotenv()


def get_database_settings():
    return {
        "host": os.getenv("PHISHGUARD_DB_HOST", "127.0.0.1"),
        "port": os.getenv("PHISHGUARD_DB_PORT", "3306"),
        "user": os.getenv("PHISHGUARD_DB_USER", "root"),
        "password": os.getenv("PHISHGUARD_DB_PASSWORD", ""),
        "database": os.getenv("PHISHGUARD_DB_NAME", "phishguard_db"),
    }


def configure_database(settings):
    host = str(settings.get("host", "")).strip()
    port_text = str(settings.get("port", "")).strip()
    user = str(settings.get("user", "")).strip()
    password = str(settings.get("password", ""))
    database = str(settings.get("database", "")).strip()

    if not host or not user or not database:
        raise ValueError("Host, username, and database name are required.")
    try:
        port = int(port_text)
    except (TypeError, ValueError) as exc:
        raise ValueError("Port must be a number.") from exc
    if port < 1 or port > 65535:
        raise ValueError("Port must be between 1 and 65535.")

    os.environ["PHISHGUARD_DB_HOST"] = host
    os.environ["PHISHGUARD_DB_PORT"] = str(port)
    os.environ["PHISHGUARD_DB_USER"] = user
    os.environ["PHISHGUARD_DB_PASSWORD"] = password
    os.environ["PHISHGUARD_DB_NAME"] = database


def save_database_settings(settings):
    env_path = Path(__file__).resolve().parent / ".env"
    values = {
        "PHISHGUARD_DB_HOST": str(settings["host"]),
        "PHISHGUARD_DB_PORT": str(settings["port"]),
        "PHISHGUARD_DB_USER": str(settings["user"]),
        "PHISHGUARD_DB_PASSWORD": str(settings.get("password", "")),
        "PHISHGUARD_DB_NAME": str(settings["database"]),
    }
    lines = ["# PhishGuard database configuration", ""]
    lines.extend(f"{key}={value}" for key, value in values.items())
    env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_database_connection(settings=None):
    if settings is None:
        connection = get_connection()
    else:
        try:
            port = int(settings["port"])
        except (TypeError, ValueError) as exc:
            raise DatabaseUnavailable("Port must be a valid number.") from exc
        try:
            connection = mysql.connector.connect(
                host=settings["host"],
                port=port,
                user=settings["user"],
                password=settings.get("password", ""),
                database=settings["database"],
                connection_timeout=5,
                use_pure=True
            )
        except (MySQLError, ValueError) as exc:
            raise DatabaseUnavailable(
                _connection_error_message(exc)
            ) from exc

    connection.close()


def get_connection():
    try:
        return mysql.connector.connect(
            host=os.getenv("PHISHGUARD_DB_HOST", "127.0.0.1"),
            port=int(os.getenv("PHISHGUARD_DB_PORT", "3306")),
            user=os.getenv("PHISHGUARD_DB_USER", "root"),
            password=os.getenv("PHISHGUARD_DB_PASSWORD", ""),
            database=os.getenv("PHISHGUARD_DB_NAME", "phishguard_db"),
            connection_timeout=5,
            use_pure=True
        )
    except (MySQLError, ValueError) as exc:
        raise DatabaseUnavailable(
            _connection_error_message(exc)
        ) from exc


def save_scan(scan_type, input_data, score, status, reasons):
    connection = get_connection()
    try:
        cursor = connection.cursor()
        cursor.execute(
            """
            INSERT INTO scan_history
            (scan_type, input_data, score, status, reasons)
            VALUES (%s, %s, %s, %s, %s)
            """,
            (scan_type, input_data, score, status, reasons)
        )
        connection.commit()
        cursor.close()
    except MySQLError as exc:
        connection.rollback()
        raise DatabaseUnavailable("Could not save the scan.") from exc
    finally:
        connection.close()


def get_scan_history():
    connection = get_connection()
    try:
        cursor = connection.cursor(dictionary=True)
        cursor.execute("""
            SELECT id, scan_type, input_data, score, status, reasons, scan_date
            FROM scan_history
            ORDER BY id DESC
        """)
        scans = cursor.fetchall()
        cursor.close()
        return scans
    except MySQLError as exc:
        raise DatabaseUnavailable("Could not load scan history.") from exc
    finally:
        connection.close()
def get_dashboard_stats():
    connection = get_connection()
    try:
        cursor = connection.cursor()
        cursor.execute("""
            SELECT
                COUNT(*),
                SUM(status = 'Safe'),
                SUM(status = 'Suspicious'),
                SUM(status = 'High Risk'),
                SUM(scan_type = 'Website'),
                SUM(scan_type = 'Email')
            FROM scan_history
        """)
        row = cursor.fetchone()
        cursor.close()
        return tuple(value or 0 for value in row)
    except MySQLError as exc:
        raise DatabaseUnavailable("Could not load dashboard statistics.") from exc
    finally:
        connection.close()

def delete_scan(scan_id):
    connection = get_connection()
    try:
        cursor = connection.cursor()
        cursor.execute(
            "DELETE FROM scan_history WHERE id = %s",
            (scan_id,)
        )
        connection.commit()
        cursor.close()
    except MySQLError as exc:
        connection.rollback()
        raise DatabaseUnavailable("Could not delete the scan.") from exc
    finally:
        connection.close()

def update_scan(scan_id, status, reasons):
    connection = get_connection()
    try:
        cursor = connection.cursor()
        cursor.execute(
            """
            UPDATE scan_history
            SET status = %s, reasons = %s
            WHERE id = %s
            """,
            (status, reasons, scan_id)
        )
        connection.commit()
        cursor.close()
    except MySQLError as exc:
        connection.rollback()
        raise DatabaseUnavailable("Could not update the scan.") from exc
    finally:
        connection.close()

def get_scan_by_id(scan_id):
    connection = get_connection()
    try:
        cursor = connection.cursor(dictionary=True)
        cursor.execute(
            """
            SELECT id, scan_type, input_data, score, status, reasons
            FROM scan_history
            WHERE id = %s
            """,
            (scan_id,)
        )
        scan = cursor.fetchone()
        cursor.close()
        return scan
    except MySQLError as exc:
        raise DatabaseUnavailable("Could not load the scan.") from exc
    finally:
        connection.close()