
- Semaine 4 (Lina) : endpoint generate() livré, modèle Ollama cybersoc-slm-nf4 (Qwen2.5-1.5B fine-tuné, GGUF Q8_0), macro-F1 0,50 / acc 0,63 sur le test ; procédure dans docs/endpoint.md ; README SLM complété.
- Semaine 1 (Boutaina) : squelette FastAPI/React avec données simulées, mocks validate_action() et execute_sandbox() (contrat 4), docs/roles.md, docker-compose ; pytest : 3 passed, PR #37.
- Semaine 2 (Boutaina) : validate_action() et execute_sandbox() réels (liste blanche, cibles protégées, revalidation, approbation obligatoire), journal d'audit, JWT et rôles, écrans (incidents, investigation, exploration du KG, approbations, audit) ; pytest : 23 passed. Reste : aligner le format d'audit avec celui d'Asmae.
