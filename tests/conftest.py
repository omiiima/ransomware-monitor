import os

# Tests must never load the real .env file (python-dotenv >= 1.2)
os.environ["PYTHON_DOTENV_DISABLED"] = "1"
