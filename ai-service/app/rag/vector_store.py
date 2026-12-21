from pathlib import Path
import chromadb

# DIRs
BASE_DIR = Path(__file__).resolve().parents[2]  # dossier ai-service
PLAYBOOKS_DIR = BASE_DIR / "app" / "playbooks"
CHROMA_DIR = BASE_DIR / "chroma_db"

client = chromadb.PersistentClient(path=str(CHROMA_DIR))
collection = client.get_or_create_collection("playbooks")


# indexer les playbooks & retourner leur longeurs
def index_playbooks() -> int:
    files = sorted(PLAYBOOKS_DIR.glob("*.md"))
    for file in files:
        collection.upsert(
            ids=[file.stem],
            documents=[file.read_text(encoding="utf-8")],
            metadatas=[{"name": file.stem}],
        )
    return len(files)

# semantic search in playbooks collections using chromadb 
def search_playbook(query: str, n: int = 1) -> list[dict]:
    result = collection.query(query_texts=[query], n_results=n)
    return [
        {"name": meta["name"], "content": doc, "distance": dist}
        for meta, doc, dist in zip(
            result["metadatas"][0], result["documents"][0], result["distances"][0]
        )
    ]