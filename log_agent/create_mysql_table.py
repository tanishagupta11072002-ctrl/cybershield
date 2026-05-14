from sqlalchemy import create_engine, Table, Column, Integer, String, DateTime, MetaData

# MySQL connection string
# MySQL connection string with correct port
DATABASE_URL = "mysql+mysqlconnector://loguser:Tanisha123@127.0.0.1:3308/log_detection"


# Create engine
engine = create_engine(DATABASE_URL, echo=True)

# Define metadata
metadata = MetaData()

# Define logs table
logs_table = Table(
    'logs', metadata,
    Column('id', Integer, primary_key=True, autoincrement=True),
    Column('filename', String(255)),
    Column('hash', String(64)),
    Column('status', String(50)),
    Column('timestamp', DateTime),
    Column('event_id', String(50)),
    Column('level', String(10)),
    Column('source', String(50))
)

# Create table in MySQL
metadata.create_all(engine)

print("Logs table created successfully!")
