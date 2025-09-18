Remove-Item -Path "venv" -Recurse -Force -ErrorAction SilentlyContinue
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
New-Item -ItemType Directory -Path "src\reports" -Force