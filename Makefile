COMPOSE := docker compose
SERVICES := authservice orderservice gateway

.PHONY: help build up start down restart ps logs

help:
	@printf '%s\n' \
		'make up       Build changed service images and start the full stack' \
		'make build    Build the Auth, Order, and Gateway images' \
		'make down     Stop and remove the Compose containers' \
		'make restart  Rebuild changed images and recreate the stack' \
		'make ps       Show service status' \
		'make logs     Follow service logs'

build:
	$(COMPOSE) build $(SERVICES)

up:
	$(COMPOSE) up --build --detach

start: up

down:
	$(COMPOSE) down

restart:
	$(COMPOSE) up --build --detach --force-recreate

ps:
	$(COMPOSE) ps

logs:
	$(COMPOSE) logs --follow $(SERVICES)
