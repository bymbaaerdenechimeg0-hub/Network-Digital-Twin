
from pathlib import Path
import pandas as pd
import networkx as nx
import matplotlib.pyplot as plt
import json

# 1. Project directory
ROOT = Path(__file__).resolve().parent.parent

# 2. Read CSV data
nodes = pd.read_csv(
    ROOT / "inventory/nodes.csv"
).fillna("")

interfaces = pd.read_csv(
    ROOT / "inventory/interfaces.csv"
).fillna("")

links = pd.read_csv(
    ROOT / "inventory/links.csv"
).fillna("")

# 3. Create graph
G = nx.Graph(name="SME Network Digital Model")

# 4. Add nodes and interface attributes
for node in nodes.to_dict("records"):
    node_id = node.pop("node_id")

    ports = interfaces[
        interfaces["node_id"] == node_id
    ].to_dict("records")

    G.add_node(
        node_id,
        **node,
        interfaces=ports
    )

# 5. Validate and add links
valid_ports = set(zip(
    interfaces["node_id"],
    interfaces["interface"]
))

for link in links.to_dict("records"):
    source = link.pop("source")
    target = link.pop("target")

    if source not in G or target not in G:
        raise ValueError("Unknown node")

    if (source, link["source_port"]) not in valid_ports:
        raise ValueError("Invalid source interface")

    if (target, link["target_port"]) not in valid_ports:
        raise ValueError("Invalid target interface")

    if G.has_edge(source, target):
        raise ValueError("Duplicate node pair")

    G.add_edge(source, target, **link)

# 6. Calculate structural parameters
n = G.number_of_nodes()
m = G.number_of_edges()

print("=== SME STRUCTURAL MODEL ===")
print("Nodes:", n)
print("Links:", m)
print("Interfaces:", len(interfaces))
print("Average degree:", round(2*m/n, 4))
print("Density:", round(nx.density(G), 4))
print("Connected:", nx.is_connected(G))
print("Tree:", nx.is_tree(G))

print("\nNode degrees:")
for node, degree in G.degree():
    print(node, ":", degree)

print("\nCritical nodes:")
print(list(nx.articulation_points(G)))

print("\nCritical links:")
print(list(nx.bridges(G)))

# 7. Adjacency matrix
A = nx.to_pandas_adjacency(G, dtype=int)

print("\nAdjacency matrix:")
print(A)

A.to_csv(ROOT / "model/adjacency_matrix.csv")

# 8. Export JSON model
with open(
    ROOT / "model/topology.json",
    "w",
    encoding="utf-8"
) as file:
    json.dump(
        nx.node_link_data(G),
        file,
        indent=4
    )

# 9. Graph layout
pos = {
    "NET": (0, 4),
    "R": (0, 3),
    "FW": (0, 2),
    "SW": (0, 1),
    "HR": (-1, 0),
    "FIN": (1, 0),
    "DMZ": (2, 2)
}

# 10. Draw topology
plt.figure(figsize=(10, 7))

nx.draw_networkx(
    G,
    pos,
    node_color="lightblue",
    node_size=2200,
    font_size=11,
    font_weight="bold",
    edge_color="gray",
    width=2
)

nx.draw_networkx_edge_labels(
    G,
    pos,
    edge_labels=nx.get_edge_attributes(
        G, "link_id"
    )
)

plt.title("SME Network Structural Digital Model")
plt.axis("off")
plt.tight_layout()

plt.savefig(
    ROOT / "results/figures/topology.png",
    dpi=300,
    bbox_inches="tight"
)

print("\nModel files created successfully.")

plt.show()
