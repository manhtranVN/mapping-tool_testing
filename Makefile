dev:
	docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build

ngrok-dev:
	docker compose -f docker-compose.yml -f docker-compose.dev.yml -f docker-compose.ngrok.yml up --build

prod:
	docker compose -f docker-compose.yml -f docker-compose.prod.yml up --build -d

down:
	docker compose -f docker-compose.yml -f docker-compose.dev.yml down

ngrok-down:
	docker compose -f docker-compose.yml -f docker-compose.dev.yml -f docker-compose.ngrok.yml down
