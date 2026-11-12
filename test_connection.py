
from sqlalchemy import text
from sqlalchemy.exc import OperationalError
from src.database.core import engine


try:
    with engine.connect() as connection:
        result = connection.execute(
            text("SELECT current_database(), current_user")
        )

        database, user = result.fetchone()

        print("Database connection successful!")
        print(f"Connected database: {database}")
        print(f"Connected user: {user}")

except OperationalError as error:
    print("Database connection failed!")
    print(f"Error type: {type(error).__name__}")

    # Show the underlying PostgreSQL/network error
    print(f"Details: {error.orig}")

except Exception as error:
    print("Unexpected error!")
    print(f"Error type: {type(error).__name__}")
    print(f"Details: {error}")
