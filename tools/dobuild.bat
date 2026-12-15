rmdir /s /q venv
python -m venv venv || echo ERRORVENV && exit /b 1
venv\Scripts\pip install --require-hashes -r tools\requirements_dev.txt --cache-dir deps_cache || echo ERRORPIP && exit /b 1
venv\Scripts\pycodestyle --max-line-length=100  || echo ERRORPEP8 && exit /b 1
venv\Scripts\pytest || echo ERRORTEST && exit /b 1
venv\Scripts\python setup.py sdist || echo ERRORSDIST && exit /b 1

