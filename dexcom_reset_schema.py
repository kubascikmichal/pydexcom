import psycopg
from dotenv import load_dotenv

from create_dexcom_schema import connection_options, create_schema


def main():
    load_dotenv()

    with psycopg.connect(**connection_options()) as conn:
        with conn.cursor() as cur:
            cur.execute("DROP SCHEMA IF EXISTS dexcom CASCADE")
        create_schema(conn)

    print("Dexcom schema was reset.")


if __name__ == "__main__":
    main()
