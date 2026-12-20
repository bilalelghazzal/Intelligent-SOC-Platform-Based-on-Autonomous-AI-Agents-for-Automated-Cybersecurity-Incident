import chromadb

from pathlib import Path


BASE_DIR = Path(__file__).resolve().parents[2]
PLAYBOOKS_DIR = BASE_DIR / "app" / "playbooks"
CHROMA_DIR = BASE_DIR / "chroma_db"

""" a concovoir apres ces deux lignes . """
client = #chromadb.PersistentClient(path=str(CHROMA_DIR))
collection = #client.get_or_create_collection("playbooks")
#1. index_playbooks()
def index_playbooks():
    files=PLAYBOOKS_DIR.glob("*.md")
    for file in files:


#2. search_playbook(query, n=1)
