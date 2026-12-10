@echo off
REM Usage : run_baseline.bat <split> <tag>    ex. run_baseline.bat val final_val
REM Lance les 3 modeles avec le prompt fige (1 run de qualite). Fichiers a cote : eval_harness_v5.py, guide_prompt.txt
set SPLIT=%1
set TAG=%2
if "%SPLIT%"=="" (echo Usage : run_baseline.bat val final_val & exit /b 1)
if "%TAG%"=="" set TAG=final
set ACTIONS=block_ip,isolate_host,disable_user,reset_password_ticket,quarantine_file,create_ticket,no_action
set OPTS=--fewshot 4 --reasoning --max-tokens 300 --schema
for %%M in (qwen2.5:1.5b qwen2.5:3b phi3.5:3.8b-mini-instruct-q4_K_M) do (
  echo === %%M ===
  python eval_harness_v5.py soc_alerts_labeled.jsonl --split %SPLIT% --model %%M --attack enterprise-attack.json --guide guide_prompt.txt --actions "%ACTIONS%" %OPTS% --tag %TAG%
)
python make_table.py soc_alerts_labeled.jsonl --splits %SPLIT% --attack enterprise-attack.json --tags %TAG%
