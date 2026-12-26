# from app.rag.vector_store import index_playbooks, search_playbook

# print("Playbooks indexés :", index_playbooks())

# queries = [
#     "Une seule IP envoie énormément de paquets SYN vers un serveur web",
#     "Des milliers d'adresses IP différentes saturent la bande passante du serveur",
#     "Essais répétés de mots de passe sur la page de connexion d'une application web",
# ]
# for query in queries:
#     best = search_playbook(query)[0]
#     print(f"- {query}\n    -> {best['name']} (distance {best['distance']:.2f})")


from app.rag.vector_store import index_playbooks, search_playbook

print("Playbooks indexés :", index_playbooks())

queries = [
    "DoS : une seule IP envoie énormément de paquets SYN vers un serveur web",
    "DDoS : des milliers d'adresses IP différentes saturent la bande passante du serveur",
    "WebAttack : essais répétés de mots de passe sur la page de connexion d'une application web",
]
for query in queries:
    print(f"- {query}")
    for r in search_playbook(query, n=3):
        print(f"    {r['name']} ({r['distance']:.2f})")