"""Minimaler Routen-Aufsatz auf Starlette.

Bewusst kein FastAPI: das zieht pydantic mit (~15 MB RAM) und bringt hier
nichts, weil SelfFile keine JSON-API mit Validierung braucht. Handler
bekommen immer (request, **pfad_parameter). Synchrone Handler laufen im
Thread-Pool, asynchrone direkt.
"""
import inspect

from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.routing import Route


class App(Starlette):
    def route_for(self, path: str, methods: list[str]):
        def deco(fn):
            is_async = inspect.iscoroutinefunction(fn)

            async def endpoint(request):
                kwargs = dict(request.path_params)
                if is_async:
                    return await fn(request, **kwargs)
                return await run_in_threadpool(fn, request, **kwargs)

            endpoint.__name__ = fn.__name__
            self.router.routes.append(Route(path, endpoint, methods=methods))
            return fn
        return deco

    def get(self, path: str):
        return self.route_for(path, ["GET"])

    def post(self, path: str):
        return self.route_for(path, ["POST"])

    def get_head(self, path: str):
        return self.route_for(path, ["GET", "HEAD"])
