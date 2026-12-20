@echo off
REM InfraSentinel CI - Mode demonstration (Windows)
REM Rejoue un scenario d'attaques : pas besoin de Npcap ni des droits administrateur.
REM Aucune regle de pare-feu n'est creee (blocages simules).
REM
REM Chatbot : demarre aussi le LLM local (llama-server de llama.cpp + modele GGUF)
REM s'il est trouve dans LLM_DIR. Par defaut : celui du projet SIRA.
REM Sans LLM, le chatbot repond avec son assistant integre.

REM Toujours travailler depuis le dossier du script (raccourci, autre dossier...)
cd /d "%~dp0"

if not exist "venv\Scripts\python.exe" (
    echo Environnement virtuel non trouve. Lancez d'abord : python setup_hackathon.py
    pause
    exit /b 1
)

if "%LLM_DIR%"=="" set "LLM_DIR=%USERPROFILE%\Desktop\SIRA\services\models\llm"
if "%LLM_MODEL%"=="" set "LLM_MODEL=Ministral-3-3B-Instruct-2512-Q4_K_M.gguf"

set CAPTURE_MODE=demo
REM Base dediee a la demo, videe a chaque lancement : la demo repart de zero
set DB_TYPE=sqlite
set "DB_SQLITE_PATH=%~dp0data\demo.db"
if exist "%~dp0data\demo.db" del /q "%~dp0data\demo.db"
set DEMO_STEP_SECONDS=15
set AGGREGATION_WINDOW=5
set CHATBOT_CLOUD_ENABLED=false
set CHATBOT_PROVIDER=llamacpp
set LLAMACPP_URL=http://127.0.0.1:8300

echo ========================================
echo   InfraSentinel CI - MODE DEMO
echo ========================================

REM Le LLM tourne peut-etre deja (SIRA lance le meme serveur sur le port 8300)
curl -s -o nul http://127.0.0.1:8300/health
if not errorlevel 1 (
    echo LLM local deja actif sur le port 8300.
    goto start_app
)
if exist "%LLM_DIR%\llama.cpp\llama-server.exe" if exist "%LLM_DIR%\%LLM_MODEL%" (
    echo Demarrage du LLM local : %LLM_MODEL%
    start "LLM local - llama-server" /min "%LLM_DIR%\llama.cpp\llama-server.exe" -m "%LLM_DIR%\%LLM_MODEL%" --host 127.0.0.1 --port 8300 --ctx-size 4096 --jinja
    goto start_app
)
echo LLM local introuvable dans "%LLM_DIR%" : le chatbot utilisera l'assistant integre.

:start_app
echo.
echo Dashboard : http://localhost:9090
echo Le mot de passe s'affiche ci-dessous s'il n'est pas defini dans .env
echo.
REM Ouvre le navigateur des que le dashboard repond (60 s max)
start "" /min powershell -NoProfile -WindowStyle Hidden -Command "for($i=0;$i -lt 60;$i++){try{Invoke-WebRequest http://127.0.0.1:9090/login -UseBasicParsing -TimeoutSec 2 | Out-Null; Start-Process http://localhost:9090; break}catch{Start-Sleep 1}}"
venv\Scripts\python.exe -u main.py
if errorlevel 1 echo.& echo L'application s'est arretee avec une erreur (voir ci-dessus). Le port 9090 est peut-etre deja utilise.
pause
