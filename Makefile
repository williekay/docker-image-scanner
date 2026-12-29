.PHONY: test demo serve seed scan-examples docker-build

test:
	PYTHONPATH=src python3 -m unittest discover -s tests -v

demo:
	python3 scripts/demo.py

serve:
	PYTHONPATH=src python3 -m docker_image_scanner serve

seed:
	PYTHONPATH=src python3 -m docker_image_scanner seed --db docker-image-scanner.db

scan-examples:
	PYTHONPATH=src python3 -m docker_image_scanner examples/Dockerfile.bad --manifest examples/manifest.json; \
	PYTHONPATH=src python3 -m docker_image_scanner examples/Dockerfile.good --min-score 90

docker-build:
	docker build -t docker-image-scanner .
