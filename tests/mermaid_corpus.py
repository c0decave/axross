"""Mermaid flowcharts as people write them (README, docs and issue style): the corpus of
tests/test_markdown_mermaid.py - name: (source, nodes, edges, subgraphs)."""

CORPUS = {
    "basic": ("""graph TD
    A[Christmas] -->|Get money| B(Go shopping)
    B --> C{Let me think}
    C -->|One| D[Laptop]
    C -->|Two| E[iPhone]
    C -->|Three| F[fa:fa-car Car]
""", 6, 5, 0),
    "lr_shapes": ("""flowchart LR
    id1(Round) --> id2([Stadium]) --> id3[[Sub]] --> id4[(Database)]
    id4 --> id5((Circle)) --> id6>Flag] --> id7{Rhombus} --> id8{{Hex}}
    id8 --> id9[/Para/] --> id10[\\ParaAlt\\] --> id11[/Trap\\] --> id12[\\Inv/] --> id13(((Double)))
""", 13, 12, 0),
    "edges": ("""flowchart TB
    A --> B
    A --- C
    A -.-> D
    A ==> E
    A --o F
    A --x G
    A <--> H
    A ~~~ I
    A -- text --> J
    A -. dotted text .-> K
    A == thick text ==> L
    A -->|pipe text| M
    A -- "quoted: text" --- N
""", 14, 13, 0),
    "ci": ("""flowchart LR
    %% a pipeline
    subgraph CI [Continuous integration]
        direction TB
        lint[Lint] --> test[Unit tests] --> build[Build]
    end
    subgraph CD [Delivery]
        stage[Stage] --> prod[Production]
    end
    push[git push] --> lint
    build --> stage
    prod -->|rollback| stage
""", 6, 6, 2),
    "nested": ("""graph TB
    c1-->a2
    subgraph one
    a1-->a2
    end
    subgraph two
    b1-->b2
    end
    subgraph three
    c1-->c2
    subgraph inner [Inner box]
      d1 --> d2
    end
    end
""", 8, 5, 4),
    "styles": ("""flowchart TD
    A[Start]:::green --> B{Choice}
    B -->|a| C[Red]:::red
    B -->|b| D[Plain]
    classDef green fill:#9f6,stroke:#333,stroke-width:2px,color:#000
    classDef red fill:#f66,stroke:#900
    class D red
    style A stroke-dasharray: 5 5
    linkStyle 0 stroke:#ff3,stroke-width:4px,color:red
    linkStyle default stroke:#999
""", 4, 3, 0),
    "cycle": ("""flowchart TD
    A --> B --> C --> A
    C --> D
    D --> D
    D --> B
""", 4, 6, 0),
    "ampersand": ("""flowchart LR
    A & B --> C & D
    C --> E
    D --> E
""", 5, 6, 0),
    "markdown_strings": ("""flowchart LR
    A["`**Bold** and _italic_`"] --> B["Line one<br/>Line two"]
    B --> C["Quoted (parens) [brackets] {braces}"]
    C --> D[Unicode: 日本語, ünïcödé, ✓]
""", 4, 3, 0),
    "click_ignored": ("""flowchart TD
    A[Docs] --> B[Site]
    click A "https://example.com" "Tooltip"
    click B callback
    accTitle: A title
    accDescr: A description
""", 2, 1, 0),
    "semicolons": ("graph LR; A-->B; B-->C; C-->A;\n", 3, 3, 0),
    "bt_rl": ("""flowchart RL
    Z --> Y --> X
    X --> W
""", 4, 3, 0),
    "decision_tree": ("""flowchart TD
    Q1{Is it working?} -->|Yes| Q2{Did you touch it?}
    Q1 -->|No| Q3{Did you touch it?}
    Q2 -->|Yes| R1[You idiot]
    Q2 -->|No| R2[Hide it]
    Q3 -->|Yes| R3[Did anyone see?]
    Q3 -->|No| R4[Does anyone care?]
    R3 -->|Yes| R5[Blame someone else]
    R3 -->|No| R2
    R4 -->|Yes| R6[Trash it]
    R4 -->|No| R7[Ignore it]
""", 10, 10, 0),
    "frontmatter_init": ("""---
title: Example
---
%%{init: {'theme': 'forest'}}%%
flowchart TD
    A --> B
""", 2, 1, 0),
    "edge_to_subgraph": ("""flowchart TB
    start --> sub1
    subgraph sub1 [Group]
        a --> b
    end
    sub1 --> done
""", 4, 3, 1),
}

SEQUENCE = """sequenceDiagram
    autonumber
    participant W as Web
    actor U as User
    U->>W: GET /
    W-->>U: 200 OK
    Note over U,W: cached
    loop retry
        U-)W: ping
    end
    alt ok
        W->>W: log
    else error
        W--xU: 500
    end
"""

UNSUPPORTED = {
    "pie": "pie title Pets\n  \"Dogs\" : 386\n",
    "gantt": "gantt\n  title T\n  section S\n  A :a1, 2024-01-01, 3d\n",
    "classDiagram": "classDiagram\n  Animal <|-- Duck\n",
    "er": "erDiagram\n  A ||--o{ B : has\n",
    "state": "stateDiagram-v2\n  [*] --> A\n",
    "new_node_syntax": "flowchart LR\n  A@{ shape: rect, label: \"x\" } --> B\n",
    "unclosed_subgraph": "flowchart TD\n  subgraph x\n  A --> B\n",
    "unclosed_shape": "flowchart TD\n  A[open --> B\n",
    "empty": "flowchart TD\n",
}
