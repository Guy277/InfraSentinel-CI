@echo off
REM InfraSentinel CI - Mode demonstration (Windows)
REM Rejoue un scenario d'attaques : pas besoin de Npcap ni des droits administrateur.
REM Aucune regle de pare-feu n'est creee (blocages simules).

if not exist "venv\Scripts\python.exe" (
    echo Environnement virtuel non trouve. Lancez d'abord : python setup_hackathon.py
    pause
    exit /b 1
)

set CAPTURE_MODE=demo
set DEMO_STEP_SECONDS=15
set AGGREGATION_WINDOW=5
set CHATBOT_CLOUD_ENABLED=false

echo ========================================
echo   InfraSentinel CI - MODE DEMO
echo ========================================
echo Dashboard : http://localhost:9090
echo Le mot de passe s'affiche ci-dessous s'il n'est pas defini dans .env
echo.
venv\Scripts\python.exe main.py
pause
