import { DynamicModule, ExecutionContext, Injectable, CanActivate, Controller, Get, Module, SetMetadata, UnauthorizedException, ForbiddenException, Inject, Req, createParamDecorator } from "@nestjs/common";
import type { Request, Response as ExpressResponse } from "express";
import { SsoClient, type SsoClientOptions } from "./client";
import { hasAnyRole, type RoleSpec } from "./claims";
import { ResourceServer, type Need } from "./resource-server";
import { createAuth, type Auth, type AuthOptions, type Session } from "./web";

export const SSO_CLIENT = Symbol("SSO_CLIENT");
export const SSO_AUTH = Symbol("SSO_AUTH");
export const SSO_RESOURCE_SERVER = Symbol("SSO_RESOURCE_SERVER");
const REQUIRED_ROLES = Symbol("SSO_REQUIRED_ROLES");
const UMA_NEED = Symbol("SSO_UMA_NEED");

export interface NestSsoOptions {
  client: SsoClientOptions;
  auth: AuthOptions;
  resourceServer?: { realm?: string; resourceCacheTtlMs?: number };
}

export interface NestSsoAsyncOptions {
  imports?: DynamicModule[];
  inject?: any[];
  useFactory: (...args: any[]) => NestSsoOptions | Promise<NestSsoOptions>;
}

export const SsoSession = createParamDecorator((_data: unknown, ctx: ExecutionContext): Session | null | undefined =>
  (ctx.switchToHttp().getRequest() as Request & { sso?: Session | null }).sso,
);

export const SsoUser = createParamDecorator((_data: unknown, ctx: ExecutionContext) =>
  (ctx.switchToHttp().getRequest() as Request & { sso?: Session | null }).sso?.profile,
);

export const RequireRoles = (...roles: RoleSpec[]) => SetMetadata(REQUIRED_ROLES, roles);
export const UmaProtect = (need: Need | ((request: Request) => Need | Promise<Need>)) => SetMetadata(UMA_NEED, need);

const requestCookie = (request: Request) => request.headers.cookie;

@Injectable()
export class SsoAuthGuard implements CanActivate {
  constructor(@Inject(SSO_AUTH) private readonly auth: Auth) {}
  async canActivate(context: ExecutionContext) {
    const request = context.switchToHttp().getRequest<Request & { sso?: Session | null }>();
    request.sso ??= await this.auth.getSession(requestCookie(request));
    if (request.sso) return true;
    throw new UnauthorizedException("Unauthenticated");
  }
}

@Injectable()
export class SsoRoleGuard implements CanActivate {
  constructor(@Inject(SSO_AUTH) private readonly auth: Auth) {}
  async canActivate(context: ExecutionContext) {
    const handler = context.getHandler();
    const roles = Reflect.getMetadata(REQUIRED_ROLES, handler) as RoleSpec[] | undefined;
    if (!roles?.length) return true;
    const request = context.switchToHttp().getRequest<Request & { sso?: Session | null }>();
    request.sso ??= await this.auth.getSession(requestCookie(request));
    if (!request.sso) throw new UnauthorizedException("Unauthenticated");
    if (!hasAnyRole(request.sso.profile, ...roles)) throw new ForbiddenException("Forbidden");
    return true;
  }
}

@Injectable()
export class SsoUmaGuard implements CanActivate {
  constructor(@Inject(SSO_RESOURCE_SERVER) private readonly resourceServer: ResourceServer) {}
  async canActivate(context: ExecutionContext) {
    const handler = context.getHandler();
    const configured = Reflect.getMetadata(UMA_NEED, handler) as Need | ((request: Request) => Need | Promise<Need>) | undefined;
    if (!configured) return true;
    const request = context.switchToHttp().getRequest<Request & { uma?: unknown }>();
    const need = typeof configured === "function" ? await configured(request) : configured;
    const result = await this.resourceServer.authorize(request.headers.authorization ?? "", need);
    if (!result.ok) {
      const response = context.switchToHttp().getResponse<ExpressResponse>();
      if (result.challenge) response.setHeader("www-authenticate", result.challenge);
      throw new (result.status === 401 ? UnauthorizedException : ForbiddenException)(result.error);
    }
    request.uma = { permissions: result.permissions, claims: result.claims };
    return true;
  }
}

@Controller("auth")
export class SsoController {
  constructor(@Inject(SSO_AUTH) private readonly auth: Auth) {}
  @Get("login") login(@Req() request: Request) { return this.respond(request, this.auth.login(this.toRequest(request))); }
  @Get("callback") callback(@Req() request: Request) { return this.respond(request, this.auth.callback(this.toRequest(request))); }
  @Get("logout") logout(@Req() request: Request) { return this.respond(request, this.auth.logout(this.toRequest(request))); }
  @Get("session") session(@Req() request: Request) { return this.respond(request, this.auth.handler(this.toRequest(request))); }
  private toRequest(request: Request) { return new Request(`${request.protocol}://${request.get("host")}${request.originalUrl}`, { method: request.method, headers: request.headers as Record<string, string> }); }
  private async respond(request: Request, result: Promise<Response | null>) {
    const response = await result;
    if (!response) return;
    const native = request.res as ExpressResponse;
    native.statusCode = response.status;
    response.headers.forEach((value, key) => native.setHeader(key, value));
    const cookies = response.headers.getSetCookie();
    if (cookies.length) native.setHeader("set-cookie", cookies);
    native.send(await response.text());
  }
}

@Module({})
export class SsoModule {
  static forRoot(options: NestSsoOptions): DynamicModule {
    return this.module(options);
  }
  static forRootAsync(options: NestSsoAsyncOptions): DynamicModule {
    return {
      module: SsoModule,
      imports: options.imports ?? [],
      providers: [
        { provide: "SSO_OPTIONS", useFactory: options.useFactory, inject: options.inject ?? [] },
        { provide: SSO_CLIENT, useFactory: (config: NestSsoOptions) => new SsoClient(config.client), inject: ["SSO_OPTIONS"] },
        { provide: SSO_AUTH, useFactory: (client: SsoClient, config: NestSsoOptions) => createAuth(client, config.auth), inject: [SSO_CLIENT, "SSO_OPTIONS"] },
        { provide: SSO_RESOURCE_SERVER, useFactory: (client: SsoClient, config: NestSsoOptions) => new ResourceServer(client, config.resourceServer), inject: [SSO_CLIENT, "SSO_OPTIONS"] },
        SsoAuthGuard, SsoRoleGuard, SsoUmaGuard,
      ],
      controllers: [SsoController],
      exports: [SSO_CLIENT, SSO_AUTH, SSO_RESOURCE_SERVER, SsoAuthGuard, SsoRoleGuard, SsoUmaGuard],
    };
  }
  private static module(options: NestSsoOptions): DynamicModule {
    return {
      module: SsoModule,
      providers: [
        { provide: SSO_CLIENT, useValue: new SsoClient(options.client) },
        { provide: SSO_AUTH, useFactory: (client: SsoClient) => createAuth(client, options.auth), inject: [SSO_CLIENT] },
        { provide: SSO_RESOURCE_SERVER, useFactory: (client: SsoClient) => new ResourceServer(client, options.resourceServer), inject: [SSO_CLIENT] },
        SsoAuthGuard, SsoRoleGuard, SsoUmaGuard,
      ],
      controllers: [SsoController],
      exports: [SSO_CLIENT, SSO_AUTH, SSO_RESOURCE_SERVER, SsoAuthGuard, SsoRoleGuard, SsoUmaGuard],
    };
  }
}

export type { Auth, AuthOptions, Session } from "./web";
export type { SsoClientOptions } from "./client";
