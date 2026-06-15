import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse
from typing import List, Optional
from fastapi import FastAPI, HTTPException, Form
from pydantic import BaseModel, Field
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtensionOID

from fastapi.responses import HTMLResponse
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtensionOID

app = FastAPI(
    title="SSL Certificate Info Extractor API",
    version="1.0.0",
    description="Production-ready API to extract and decode X.509 certificate metadata locally."
)


HTML_CONTENT = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SSL/TLS Certificate Information Extractor</title>
    <meta name="description" content="A premium, production-grade tool to extract live site SSL/TLS certificate details or parse raw PEM blocks locally.">
    <!-- Google Fonts -->
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
    <!-- Tailwind CSS CDN -->
    <script src="https://cdn.tailwindcss.com"></script>
    <script>
        tailwind.config = {
            theme: {
                extend: {
                    fontFamily: {
                        sans: ['"Plus Jakarta Sans"', 'sans-serif'],
                        mono: ['"JetBrains Mono"', 'monospace'],
                    },
                    colors: {
                        brand: {
                            dark: '#030303',
                            card: '#09090b',
                            border: '#18181b',
                            glow: '#6366f1',
                        }
                    }
                }
            }
        }
    </script>
    <style>
        body {
            background: radial-gradient(circle at 50% 0%, #111026 0%, #030303 70%);
            font-family: 'Plus Jakarta Sans', sans-serif;
        }
        .glass {
            background: rgba(9, 9, 11, 0.45);
            backdrop-filter: blur(12px);
            -webkit-backdrop-filter: blur(12px);
            border: 1px solid rgba(255, 255, 255, 0.05);
        }
        .glow-hover:hover {
            box-shadow: 0 0 25px rgba(99, 102, 241, 0.25);
        }
    </style>
</head>
<body class="min-h-screen text-zinc-100 flex flex-col justify-between overflow-x-hidden selection:bg-indigo-500/30 selection:text-indigo-200">

    <!-- Navbar/Header -->
    <header class="w-full max-w-6xl mx-auto px-6 py-8 flex items-center justify-between">
        <div class="flex items-center space-x-3">
            <div class="w-10 h-10 rounded-xl bg-gradient-to-tr from-indigo-500 to-cyan-500 flex items-center justify-center shadow-lg shadow-indigo-500/20">
                <svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="2" stroke="currentColor" class="w-5.5 h-5.5 text-brand-dark">
                    <path stroke-linecap="round" stroke-linejoin="round" d="M16.5 10.5V6.75a4.5 4.5 0 10-9 0v3.75m-.75 11.25h10.5a2.25 2.25 0 002.25-2.25v-6.75a2.25 2.25 0 00-2.25-2.25H6.75a2.25 2.25 0 00-2.25 2.25v6.75a2.25 2.25 0 002.25 2.25z" />
                </svg>
            </div>
            <div>
                <h1 class="text-xl font-bold tracking-tight bg-clip-text text-transparent bg-gradient-to-r from-zinc-100 to-zinc-400">SSL Extractor</h1>
                <p class="text-xs text-zinc-500">X.509 Cryptographic Engine</p>
            </div>
        </div>
        <div class="flex items-center space-x-4">
            <a href="/docs" target="_blank" class="text-xs text-zinc-400 hover:text-zinc-100 transition flex items-center gap-1 bg-zinc-900/60 border border-zinc-800 px-3 py-1.5 rounded-lg hover:border-zinc-700">
                API Docs
                <svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="2" stroke="currentColor" class="w-3 h-3">
                    <path stroke-linecap="round" stroke-linejoin="round" d="M13.5 6H5.25A2.25 2.25 0 003 8.25v10.5A2.25 2.25 0 005.25 21h10.5A2.25 2.25 0 0018 18.75V10.5m-10.5 6L21 3m0 0h-5.25M21 3v5.25" />
                </svg>
            </a>
        </div>
    </header>

    <!-- Main Workspace -->
    <main class="w-full max-w-4xl mx-auto px-6 flex-grow flex flex-col justify-center py-6">
        
        <!-- Header Info -->
        <div class="text-center mb-8">
            <h2 id="main-heading" class="text-3.5xl md:text-4.5xl font-extrabold tracking-tight bg-clip-text text-transparent bg-gradient-to-r from-zinc-100 via-indigo-300 to-cyan-300">
                Inspect SSL Certificates Instantly
            </h2>
            <p class="text-zinc-400 mt-2 text-sm md:text-base max-w-lg mx-auto">
                Scan live domains or decode PEM-encoded certificate blocks with strict compliance and detailed breakdown.
            </p>
        </div>

        <!-- Glass container -->
        <div class="glass w-full rounded-2xl border border-zinc-800/80 shadow-2xl p-6 md:p-8">
            
            <!-- Tab Switchers -->
            <div class="flex border-b border-zinc-800/80 pb-4 mb-6 gap-2">
                <button id="tab-url" onclick="switchTab('url')" class="px-5 py-2.5 rounded-xl text-sm font-semibold transition-all duration-300 bg-indigo-500/10 border border-indigo-500/20 text-indigo-300 shadow-lg shadow-indigo-500/5 flex items-center gap-2">
                    <svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="2" stroke="currentColor" class="w-4 h-4">
                        <path stroke-linecap="round" stroke-linejoin="round" d="M12 21a9.004 9.004 0 008.716-6.747M12 21a9.004 9.004 0 01-8.716-6.747M12 21c2.485 0 4.5-4.03 4.5-9S14.485 3 12 3m0 18c-2.485 0-4.5-4.03-4.5-9S9.515 3 12 3m0 0a8.997 8.997 0 017.843 4.582M12 3a8.997 8.997 0 00-7.843 4.582m15.686 0A11.953 11.953 0 0112 10.5c-2.998 0-5.74-1.1-7.843-2.918m15.686 0A8.959 8.959 0 0121 12c0 .778-.099 1.533-.284 2.253m0 0A17.919 17.919 0 0112 16.5c-3.162 0-6.133-.815-8.716-2.247m0 0A9.015 9.015 0 013 12c0-.778.099-1.533.284-2.253" />
                    </svg>
                    Remote Extractor
                </button>
                <button id="tab-pem" onclick="switchTab('pem')" class="px-5 py-2.5 rounded-xl text-sm font-semibold transition-all duration-300 text-zinc-400 hover:text-zinc-200 flex items-center gap-2">
                    <svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="2" stroke="currentColor" class="w-4 h-4">
                        <path stroke-linecap="round" stroke-linejoin="round" d="M19.5 14.25v-2.625a3.375 3.375 0 00-3.375-3.375h-1.5A1.125 1.125 0 0113.5 7.125v-1.5a3.375 3.375 0 00-3.375-3.375H8.25m0 12.75h7.5m-7.5 3H12M10.5 2.25H5.625c-.621 0-1.125.504-1.125 1.125v17.25c0 .621.504 1.125 1.125 1.125h12.75c.621 0 1.125-.504 1.125-1.125V11.25a9 9 0 00-9-9z" />
                    </svg>
                    PEM Decoder
                </button>
            </div>

            <!-- TAB 1: URL Scanner -->
            <div id="panel-url" class="space-y-4">
                <form onsubmit="handleUrlSubmit(event)" class="space-y-4">
                    <div class="relative">
                        <label for="url-input" class="sr-only">Domain or URL</label>
                        <div class="absolute inset-y-0 left-0 pl-4 flex items-center pointer-events-none text-zinc-500">
                            <span class="text-xs uppercase tracking-wider font-bold">HTTPS://</span>
                        </div>
                        <input id="url-input" type="text" required placeholder="example.com" class="w-full pl-20 pr-4 py-4 bg-zinc-950/80 border border-zinc-800 rounded-xl focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500 focus:outline-none transition text-sm text-zinc-200 placeholder-zinc-600 font-medium">
                    </div>
                    <button type="submit" id="btn-url-submit" class="w-full py-4 bg-gradient-to-r from-indigo-500 to-cyan-500 text-brand-dark hover:from-indigo-400 hover:to-cyan-400 transition font-bold text-sm tracking-wide rounded-xl glow-hover flex items-center justify-center gap-2">
                        <span>Extract SSL Certificate</span>
                        <svg id="spinner-url" class="hidden animate-spin h-5 w-5 text-brand-dark" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24">
                            <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
                            <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
                        </svg>
                    </button>
                </form>
            </div>

            <!-- TAB 2: PEM Decoder -->
            <div id="panel-pem" class="hidden space-y-4">
                <form onsubmit="handlePemSubmit(event)" class="space-y-4">
                    <div class="relative">
                        <label for="pem-input" class="sr-only">PEM Certificate</label>
                        <textarea id="pem-input" rows="8" required placeholder="-----BEGIN CERTIFICATE-----&#10;MIIF...&#10;-----END CERTIFICATE-----" class="w-full p-4 bg-zinc-950/80 border border-zinc-800 rounded-xl focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500 focus:outline-none transition text-xs text-zinc-300 font-mono placeholder-zinc-700 leading-relaxed"></textarea>
                    </div>
                    <button type="submit" id="btn-pem-submit" class="w-full py-4 bg-gradient-to-r from-indigo-500 to-cyan-500 text-brand-dark hover:from-indigo-400 hover:to-cyan-400 transition font-bold text-sm tracking-wide rounded-xl glow-hover flex items-center justify-center gap-2">
                        <span>Decode Certificate Block</span>
                        <svg id="spinner-pem" class="hidden animate-spin h-5 w-5 text-brand-dark" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24">
                            <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
                            <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
                        </svg>
                    </button>
                </form>
            </div>

            <!-- Error Notification -->
            <div id="error-box" class="hidden mt-6 p-4 bg-red-950/20 border border-red-800/40 rounded-xl text-red-400 flex items-start gap-3 shadow-lg shadow-red-950/10">
                <svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="2" stroke="currentColor" class="w-5 h-5 flex-shrink-0 mt-0.5">
                    <path stroke-linecap="round" stroke-linejoin="round" d="M12 9v3.75m9-.75a9 9 0 11-18 0 9 9 0 0118 0zm-9 3.75h.008v.008H12v-.008z" />
                </svg>
                <div class="flex-grow">
                    <h4 class="font-bold text-sm">Failed to process request</h4>
                    <p id="error-message" class="text-xs mt-1 text-red-300/80 leading-relaxed"></p>
                </div>
                <button onclick="dismissError()" class="text-red-400 hover:text-red-300">
                    <svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="2" stroke="currentColor" class="w-4 h-4">
                        <path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12" />
                    </svg>
                </button>
            </div>

            <!-- Output Visualizer Section -->
            <div id="output-section" class="hidden mt-8 border-t border-zinc-800/80 pt-8 space-y-6">
                
                <!-- Security Summary Card -->
                <div id="security-header" class="flex flex-col md:flex-row items-start md:items-center justify-between p-5 rounded-xl border border-zinc-800 bg-zinc-950/50 shadow-md gap-4">
                    <div class="flex items-center gap-4">
                        <div id="security-icon" class="w-12 h-12 rounded-xl flex items-center justify-center shadow-md">
                            <!-- Injected SVG -->
                        </div>
                        <div>
                            <div class="flex items-center gap-2">
                                <h3 id="security-title" class="font-bold text-lg text-zinc-100">Certificate Status</h3>
                                <span id="security-badge" class="px-2 py-0.5 text-[10px] font-extrabold uppercase tracking-wide rounded"></span>
                            </div>
                            <p id="security-desc" class="text-xs text-zinc-400 mt-0.5"></p>
                        </div>
                    </div>
                    
                    <!-- Progress meter -->
                    <div class="w-full md:w-48 space-y-1.5">
                        <div class="flex justify-between text-[11px] font-bold text-zinc-500">
                            <span>VALIDITY METRIC</span>
                            <span id="days-remaining-label" class="text-zinc-300"></span>
                        </div>
                        <div class="h-2 w-full bg-zinc-900 border border-zinc-800 rounded-full overflow-hidden">
                            <div id="validity-progress" class="h-full rounded-full transition-all duration-500"></div>
                        </div>
                    </div>
                </div>

                <!-- Structured Properties Grid -->
                <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <!-- Column 1: Subject -->
                    <div class="p-5 rounded-xl border border-zinc-800 bg-zinc-950/40 space-y-3.5">
                        <div class="flex items-center gap-2 text-zinc-400 border-b border-zinc-800/80 pb-2">
                            <svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="2" stroke="currentColor" class="w-4 h-4 text-indigo-400">
                                <path stroke-linecap="round" stroke-linejoin="round" d="M17.982 18.725A7.488 7.488 0 0012 15.75a7.488 7.488 0 00-5.982 2.975m11.963 0a9 9 0 10-11.963 0m11.963 0A8.966 8.966 0 0112 21a8.966 8.966 0 01-5.982-2.275M15 9.75a3 3 0 11-6 0 3 3 0 016 0z" />
                            </svg>
                            <span class="text-xs font-extrabold uppercase tracking-wider">Subject Identity</span>
                        </div>
                        <div class="space-y-2.5">
                            <div>
                                <label class="text-[10px] font-bold text-zinc-500 uppercase block">Common Name (CN)</label>
                                <span id="prop-cn" class="text-sm font-semibold text-zinc-200"></span>
                            </div>
                            <div>
                                <label class="text-[10px] font-bold text-zinc-500 uppercase block">Organization (O)</label>
                                <span id="prop-org" class="text-sm font-semibold text-zinc-200"></span>
                            </div>
                            <div>
                                <label class="text-[10px] font-bold text-zinc-500 uppercase block">Requested Hostname</label>
                                <span id="prop-host" class="text-sm font-semibold text-zinc-200"></span>
                            </div>
                        </div>
                    </div>

                    <!-- Column 2: Issuer -->
                    <div class="p-5 rounded-xl border border-zinc-800 bg-zinc-950/40 space-y-3.5">
                        <div class="flex items-center gap-2 text-zinc-400 border-b border-zinc-800/80 pb-2">
                            <svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="2" stroke="currentColor" class="w-4 h-4 text-indigo-400">
                                <path stroke-linecap="round" stroke-linejoin="round" d="M9 12.75L11.25 15 15 9.75M21 12c0 1.268-.63 2.39-1.593 3.068a3.745 3.745 0 01-1.043 3.296 3.745 3.745 0 01-3.296 1.043A3.745 3.745 0 0110.5 21a3.745 3.745 0 01-3.068-1.593 3.746 3.746 0 01-3.296-1.043 3.745 3.745 0 01-1.043-3.296A3.745 3.745 0 013 12c0-1.268.63-2.39 1.593-3.068a3.745 3.745 0 011.043-3.296 3.746 3.746 0 013.296-1.043A3.746 3.746 0 0112 3c1.268 0 2.39.63 3.068 1.593a3.746 3.746 0 013.296 1.043 3.746 3.746 0 011.043 3.296A3.745 3.745 0 0121 12z" />
                            </svg>
                            <span class="text-xs font-extrabold uppercase tracking-wider">Signing Authority</span>
                        </div>
                        <div class="space-y-2.5">
                            <div>
                                <label class="text-[10px] font-bold text-zinc-500 uppercase block">Issuer Common Name</label>
                                <span id="prop-issuer-cn" class="text-sm font-semibold text-zinc-200"></span>
                            </div>
                            <div>
                                <label class="text-[10px] font-bold text-zinc-500 uppercase block">Issuer Organization</label>
                                <span id="prop-issuer-org" class="text-sm font-semibold text-zinc-200"></span>
                            </div>
                            <div>
                                <label class="text-[10px] font-bold text-zinc-500 uppercase block">Signature Algorithm</label>
                                <span id="prop-algo" class="text-sm font-mono text-zinc-200"></span>
                            </div>
                        </div>
                    </div>
                </div>

                <!-- Column 3: Dates & Hardware Info -->
                <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div class="p-5 rounded-xl border border-zinc-800 bg-zinc-950/40 space-y-3.5">
                        <div class="flex items-center gap-2 text-zinc-400 border-b border-zinc-800/80 pb-2">
                            <svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="2" stroke="currentColor" class="w-4 h-4 text-indigo-400">
                                <path stroke-linecap="round" stroke-linejoin="round" d="M6.75 3v2.25M17.25 3v2.25M3 18.75V7.5a2.25 2.25 0 012.25-2.25h13.5A2.25 2.25 0 0121 7.5v11.25m-18 0A2.25 2.25 0 005.25 21h13.5A2.25 2.25 0 0021 18.75m-18 0v-7.5A2.25 2.25 0 015.25 9h13.5A2.25 2.25 0 0121 11.25v7.5" />
                            </svg>
                            <span class="text-xs font-extrabold uppercase tracking-wider">Timeline Validity</span>
                        </div>
                        <div class="space-y-2.5">
                            <div>
                                <label class="text-[10px] font-bold text-zinc-500 uppercase block">Activation Date (valid_from)</label>
                                <span id="prop-from" class="text-sm font-semibold text-zinc-300"></span>
                            </div>
                            <div>
                                <label class="text-[10px] font-bold text-zinc-500 uppercase block">Expiration Date (valid_to)</label>
                                <span id="prop-to" class="text-sm font-semibold text-zinc-300"></span>
                            </div>
                        </div>
                    </div>

                    <div class="p-5 rounded-xl border border-zinc-800 bg-zinc-950/40 space-y-3.5">
                        <div class="flex items-center gap-2 text-zinc-400 border-b border-zinc-800/80 pb-2">
                            <svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="2" stroke="currentColor" class="w-4 h-4 text-indigo-400">
                                <path stroke-linecap="round" stroke-linejoin="round" d="M12 9v6m3-3H9m12 0a9 9 0 11-18 0 9 9 0 0118 0z" />
                            </svg>
                            <span class="text-xs font-extrabold uppercase tracking-wider">Technical Details</span>
                        </div>
                        <div class="space-y-2.5">
                            <div>
                                <label class="text-[10px] font-bold text-zinc-500 uppercase block">Serial Number</label>
                                <span id="prop-serial" class="text-xs font-mono text-zinc-400 break-all"></span>
                            </div>
                        </div>
                    </div>
                </div>

                <!-- SAN Names List -->
                <div class="p-5 rounded-xl border border-zinc-800 bg-zinc-950/40 space-y-3">
                    <div class="flex items-center gap-2 text-zinc-400 border-b border-zinc-800/80 pb-2">
                        <svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="2" stroke="currentColor" class="w-4 h-4 text-indigo-400">
                            <path stroke-linecap="round" stroke-linejoin="round" d="M8.25 6.75h12M8.25 12h12m-12 5.25h12M3.75 6.75h.007v.008H3.75V6.75zm.375 0a.375.375 0 11-.75 0 .375.375 0 01.75 0zM3.75 12h.007v.008H3.75V12zm.375 0a.375.375 0 11-.75 0 .375.375 0 01.75 0zm-.375 5.25h.007v.008H3.75v-.008zm.375 0a.375.375 0 11-.75 0 .375.375 0 01.75 0z" />
                        </svg>
                        <span class="text-xs font-extrabold uppercase tracking-wider">Subject Alternative Names (SANs)</span>
                    </div>
                    <div id="prop-sans-container" class="flex flex-wrap gap-2 pt-1">
                        <!-- Injected badges -->
                    </div>
                </div>

                <!-- Raw JSON Accordion -->
                <div class="rounded-xl border border-zinc-800 overflow-hidden bg-zinc-950/40">
                    <button onclick="toggleJson()" class="w-full flex items-center justify-between p-4 hover:bg-zinc-900/40 transition">
                        <div class="flex items-center gap-2 text-zinc-400">
                            <svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="2" stroke="currentColor" class="w-4 h-4 text-indigo-400">
                                <path stroke-linecap="round" stroke-linejoin="round" d="M17.25 8.25L21 12m0 0l-3.75 3.75M21 12H3" />
                            </svg>
                            <span class="text-xs font-extrabold uppercase tracking-wider">Raw JSON Payload</span>
                        </div>
                        <svg id="json-arrow" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="2" stroke="currentColor" class="w-4 h-4 transition-transform duration-300">
                            <path stroke-linecap="round" stroke-linejoin="round" d="M19.5 8.25l-7.5 7.5-7.5-7.5" />
                        </svg>
                    </button>
                    <div id="json-panel" class="hidden border-t border-zinc-800 bg-zinc-950 p-4 relative">
                        <button onclick="copyRawJson()" class="absolute top-4 right-4 text-xs bg-zinc-900 hover:bg-zinc-800 text-zinc-400 hover:text-zinc-200 border border-zinc-800 px-3 py-1.5 rounded-lg transition flex items-center gap-1">
                            <svg id="copy-icon" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="2" stroke="currentColor" class="w-3.5 h-3.5">
                                <path stroke-linecap="round" stroke-linejoin="round" d="M8.25 7.5V6.108c0-1.135.845-2.098 1.976-2.192.373-.03.748-.057 1.123-.08M15.75 18H18a2.25 2.25 0 002.25-2.25V6.108c0-1.135-.845-2.098-1.976-2.192a48.424 48.424 0 00-1.123-.08M15.75 18.75v-1.875a3.375 3.375 0 00-3.375-3.375h-1.5a1.125 1.125 0 01-1.125-1.125v-1.5A3.375 3.375 0 006.375 7.5H5.25m11.9-3.664A2.251 2.251 0 0015 2.25h-1.5a2.251 2.251 0 00-2.15 1.586m5.8 0c.065.21.1.433.1.664v.75h-6V4.5c0-.231.035-.454.1-.664M6.75 7.5H4.875c-.621 0-1.125.504-1.125 1.125v12c0 .621.504 1.125 1.125 1.125h9.75c.621 0 1.125-.504 1.125-1.125V16.5a9 9 0 00-9-9z" />
                            </svg>
                            <span id="copy-text">Copy JSON</span>
                        </button>
                        <pre class="overflow-x-auto text-[11px] leading-relaxed font-mono text-indigo-300 max-h-96 pr-24" id="raw-json-block"></pre>
                    </div>
                </div>

            </div>

        </div>
    </main>

    <!-- Footer -->
    <footer class="w-full text-center py-8 border-t border-zinc-900/60 bg-zinc-950/20 text-xs text-zinc-600 font-medium">
        <p>© 2026 SSL/TLS Cryptographic Extractor. Built with FastAPI & Python Cryptography.</p>
    </footer>

    <!-- JavaScript Actions -->
    <script>
        let currentTab = 'url';
        let latestJsonResult = null;

        function switchTab(tab) {
            currentTab = tab;
            const tabUrl = document.getElementById('tab-url');
            const tabPem = document.getElementById('tab-pem');
            const panelUrl = document.getElementById('panel-url');
            const panelPem = document.getElementById('panel-pem');

            if (tab === 'url') {
                tabUrl.className = "px-5 py-2.5 rounded-xl text-sm font-semibold transition-all duration-300 bg-indigo-500/10 border border-indigo-500/20 text-indigo-300 shadow-lg shadow-indigo-500/5 flex items-center gap-2";
                tabPem.className = "px-5 py-2.5 rounded-xl text-sm font-semibold transition-all duration-300 text-zinc-400 hover:text-zinc-200 flex items-center gap-2";
                panelUrl.classList.remove('hidden');
                panelPem.classList.add('hidden');
            } else {
                tabPem.className = "px-5 py-2.5 rounded-xl text-sm font-semibold transition-all duration-300 bg-indigo-500/10 border border-indigo-500/20 text-indigo-300 shadow-lg shadow-indigo-500/5 flex items-center gap-2";
                tabUrl.className = "px-5 py-2.5 rounded-xl text-sm font-semibold transition-all duration-300 text-zinc-400 hover:text-zinc-200 flex items-center gap-2";
                panelPem.classList.remove('hidden');
                panelUrl.classList.add('hidden');
            }
        }

        function dismissError() {
            document.getElementById('error-box').classList.add('hidden');
        }

        function triggerLoader(show, type) {
            const spinner = document.getElementById(`spinner-${type}`);
            const btn = document.getElementById(`btn-${type}-submit`);
            if (show) {
                spinner.classList.remove('hidden');
                btn.disabled = true;
                btn.classList.add('opacity-80', 'cursor-not-allowed');
            } else {
                spinner.classList.add('hidden');
                btn.disabled = false;
                btn.classList.remove('opacity-80', 'cursor-not-allowed');
            }
        }

        async function handleUrlSubmit(e) {
            e.preventDefault();
            dismissError();
            const inputVal = document.getElementById('url-input').value.trim();
            if (!inputVal) return;

            triggerLoader(true, 'url');
            
            const formData = new FormData();
            formData.append('target_url', inputVal);

            try {
                const response = await fetch('/api/v1/extract-from-url', {
                    method: 'POST',
                    body: formData
                });
                
                const result = await response.json();
                if (!response.ok) {
                    throw new Error(result.detail || 'Failed to extract certificate details.');
                }
                
                renderResults(result);
            } catch (err) {
                document.getElementById('error-message').innerText = err.message;
                document.getElementById('error-box').classList.remove('hidden');
                document.getElementById('output-section').classList.add('hidden');
            } finally {
                triggerLoader(false, 'url');
            }
        }

        async function handlePemSubmit(e) {
            e.preventDefault();
            dismissError();
            const pemText = document.getElementById('pem-input').value.trim();
            if (!pemText) return;

            triggerLoader(true, 'pem');

            try {
                const response = await fetch('/api/v1/decode-pem', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ pem_text: pemText })
                });

                const result = await response.json();
                if (!response.ok) {
                    throw new Error(result.detail || 'Failed to decode PEM certificate.');
                }

                renderResults(result);
            } catch (err) {
                document.getElementById('error-message').innerText = err.message;
                document.getElementById('error-box').classList.remove('hidden');
                document.getElementById('output-section').classList.add('hidden');
            } finally {
                triggerLoader(false, 'pem');
            }
        }

        function renderResults(data) {
            latestJsonResult = data;
            document.getElementById('output-section').classList.remove('hidden');

            // Render text properties
            document.getElementById('prop-cn').innerText = data.common_name || 'N/A';
            document.getElementById('prop-org').innerText = data.organization || 'N/A';
            document.getElementById('prop-host').innerText = data.hostname || 'N/A';
            document.getElementById('prop-issuer-cn').innerText = data.issuer_common_name || 'N/A';
            document.getElementById('prop-issuer-org').innerText = data.issuer_organization || 'N/A';
            document.getElementById('prop-algo').innerText = data.signature_algorithm;
            document.getElementById('prop-from').innerText = new Date(data.valid_from).toLocaleString();
            document.getElementById('prop-to').innerText = new Date(data.valid_to).toLocaleString();
            document.getElementById('prop-serial').innerText = data.serial_number;

            // Render SANs
            const sansContainer = document.getElementById('prop-sans-container');
            sansContainer.innerHTML = '';
            if (data.subject_alternative_names && data.subject_alternative_names.length > 0) {
                data.subject_alternative_names.forEach(name => {
                    const badge = document.createElement('span');
                    badge.className = "text-[11px] font-semibold bg-zinc-900 border border-zinc-800 text-cyan-400 px-2.5 py-1 rounded-lg flex items-center gap-1 hover:border-cyan-500/30 transition duration-300";
                    badge.innerHTML = `<span>${name}</span>`;
                    sansContainer.appendChild(badge);
                });
            } else {
                sansContainer.innerHTML = `<span class="text-xs text-zinc-600 font-medium italic">No Subject Alternative Names present.</span>`;
            }

            // Expiry progress
            const progress = document.getElementById('validity-progress');
            const label = document.getElementById('days-remaining-label');
            const totalDays = 90; // Default estimate
            const pct = Math.max(0, Math.min(100, (data.days_remaining / totalDays) * 100));

            // Set progress bar classes
            if (data.is_expired) {
                progress.className = "h-full rounded-full transition-all duration-500 bg-red-500";
                progress.style.width = '100%';
                label.className = "text-red-400 font-bold";
                label.innerText = 'EXPIRED';
            } else {
                if (data.days_remaining <= 14) {
                    progress.className = "h-full rounded-full transition-all duration-500 bg-amber-500 animate-pulse";
                    label.className = "text-amber-400 font-bold";
                } else {
                    progress.className = "h-full rounded-full transition-all duration-500 bg-emerald-500";
                    label.className = "text-emerald-400 font-bold";
                }
                progress.style.width = `${pct}%`;
                label.innerText = `${data.days_remaining} DAYS LEFT`;
            }

            // Status Card Branding
            const header = document.getElementById('security-header');
            const icon = document.getElementById('security-icon');
            const title = document.getElementById('security-title');
            const badge = document.getElementById('security-badge');
            const desc = document.getElementById('security-desc');

            const secureSvg = `<svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="2.5" stroke="currentColor" class="w-6 h-6 text-emerald-950"><path stroke-linecap="round" stroke-linejoin="round" d="M9 12.75L11.25 15 15 9.75m-3-7.036A11.959 11.959 0 013.598 6 11.99 11.99 0 003 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.57-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285z" /></svg>`;
            const warningSvg = `<svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="2.5" stroke="currentColor" class="w-6 h-6 text-amber-950"><path stroke-linecap="round" stroke-linejoin="round" d="M12 9v3.75m-9.303 3.376c-.866 1.5.217 3.374 1.948 3.374h14.71c1.73 0 2.813-1.874 1.948-3.374L13.949 3.378c-.866-1.5-3.032-1.5-3.898 0L2.697 16.126zM12 15.75h.007v.008H12v-.008z" /></svg>`;
            const dangerSvg = `<svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="2.5" stroke="currentColor" class="w-6 h-6 text-red-950"><path stroke-linecap="round" stroke-linejoin="round" d="M12 9v3.75m0-10.036A11.959 11.959 0 013.598 6 11.99 11.99 0 003 9.75c0 5.592 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.57-.598-3.75h-.152c-3.196 0-6.1-1.249-8.25-3.286zm0 13.036h.008v.008H12v-.008z" /></svg>`;

            if (data.is_expired) {
                header.className = "flex flex-col md:flex-row items-start md:items-center justify-between p-5 rounded-xl border border-red-500/25 bg-red-950/10 shadow-lg shadow-red-950/5 gap-4";
                icon.className = "w-12 h-12 rounded-xl flex items-center justify-center shadow-md bg-red-500 shadow-red-500/20";
                icon.innerHTML = dangerSvg;
                title.innerText = "Certificate Expired";
                badge.className = "px-2 py-0.5 text-[10px] font-extrabold uppercase tracking-wide rounded bg-red-500 text-brand-dark";
                badge.innerText = "Critical";
                desc.innerText = "This SSL certificate has expired and is no longer providing secure encryption.";
            } else if (data.days_remaining <= 14) {
                header.className = "flex flex-col md:flex-row items-start md:items-center justify-between p-5 rounded-xl border border-amber-500/25 bg-amber-950/10 shadow-lg shadow-amber-950/5 gap-4";
                icon.className = "w-12 h-12 rounded-xl flex items-center justify-center shadow-md bg-amber-500 shadow-amber-500/20";
                icon.innerHTML = warningSvg;
                title.innerText = "Expires Soon";
                badge.className = "px-2 py-0.5 text-[10px] font-extrabold uppercase tracking-wide rounded bg-amber-500 text-brand-dark";
                badge.innerText = "Warning";
                desc.innerText = `This certificate will expire in ${data.days_remaining} days. Plan renewal immediately.`;
            } else {
                header.className = "flex flex-col md:flex-row items-start md:items-center justify-between p-5 rounded-xl border border-emerald-500/20 bg-emerald-950/5 shadow-lg shadow-emerald-950/5 gap-4";
                icon.className = "w-12 h-12 rounded-xl flex items-center justify-center shadow-md bg-emerald-500 shadow-emerald-500/20";
                icon.innerHTML = secureSvg;
                title.innerText = "Certificate is Active";
                badge.className = "px-2 py-0.5 text-[10px] font-extrabold uppercase tracking-wide rounded bg-emerald-500 text-brand-dark";
                badge.innerText = "Active";
                desc.innerText = "The certificate is valid, cryptographically active, and correctly configured.";
            }

            // Fill Raw JSON block
            document.getElementById('raw-json-block').innerText = JSON.stringify(data, null, 4);
        }

        function toggleJson() {
            const panel = document.getElementById('json-panel');
            const arrow = document.getElementById('json-arrow');
            if (panel.classList.contains('hidden')) {
                panel.classList.remove('hidden');
                arrow.classList.add('rotate-180');
            } else {
                panel.classList.add('hidden');
                arrow.classList.remove('rotate-180');
            }
        }

        function copyRawJson() {
            if (!latestJsonResult) return;
            const text = JSON.stringify(latestJsonResult, null, 4);
            navigator.clipboard.writeText(text).then(() => {
                const btnText = document.getElementById('copy-text');
                btnText.innerText = "Copied!";
                setTimeout(() => {
                    btnText.innerText = "Copy JSON";
                }, 2000);
            });
        }
    </script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def serve_ui():
    return HTMLResponse(content=HTML_CONTENT)


# -----------------------------------------------------------------------------
# 1. Pydantic Models for Strict Data Serialization
# -----------------------------------------------------------------------------

class CertificateInfoResponse(BaseModel):
    hostname: Optional[str] = Field(None, description="The evaluated domain name")
    common_name: Optional[str] = Field(None, description="Primary domain covered by the certificate")
    organization: Optional[str] = Field(None, description="Organization owning the certificate")
    issuer_common_name: Optional[str] = Field(None, description="Common Name of the signing Certificate Authority")
    issuer_organization: Optional[str] = Field(None, description="Organization of the Certificate Authority")
    valid_from: str = Field(..., description="Activation timestamp in ISO 8601 UTC format")
    valid_to: str = Field(..., description="Expiration timestamp in ISO 8601 UTC format")
    days_remaining: int = Field(..., description="Days remaining until expiration")
    is_expired: bool = Field(..., description="Evaluation of whether the certificate is currently expired")
    serial_number: str = Field(..., description="Unique certificate serial number string")
    signature_algorithm: str = Field(..., description="Hashing and encryption algorithm combination")
    subject_alternative_names: List[str] = Field(default_factory=list, description="List of all SAN domains covered")


class PemRequest(BaseModel):
    pem_text: str = Field(..., description="The complete raw PEM string including BEGIN/END headers")


# -----------------------------------------------------------------------------
# 2. Core Cryptographic Parser Utility
# -----------------------------------------------------------------------------
def parse_x509_certificate(cert: x509.Certificate, hostname: Optional[str] = None) -> CertificateInfoResponse:
    """
    Parses a cryptography.x509 object into the unified API response model.
    """
    # Helper to clean up OID parsing
    def extract_oid(name_object, oid) -> Optional[str]:
        attrs = name_object.get_attributes_for_oid(oid)
        return attrs[0].value if attrs else None

    subject = cert.subject
    issuer = cert.issuer
    
    # Calculate lifespans natively with timezone awareness (UTC)
    now_utc = datetime.now(timezone.utc)
    valid_from_utc = cert.not_valid_before_utc
    valid_to_utc = cert.not_valid_after_utc
    
    days_remaining = (valid_to_utc - now_utc).days
    is_expired = now_utc > valid_to_utc

    # Extract Subject Alternative Names safely if extension exists
    san_list = []
    try:
        san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        san_list = san_ext.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        pass  # Extension not present in old or specific non-web certificates

    # Make the signature algorithm upper case if it's a known string name (e.g. sha256 -> SHA256)
    sig_algo = "Unknown"
    if cert.signature_hash_algorithm:
        sig_algo = cert.signature_hash_algorithm.name.upper()

    return CertificateInfoResponse(
        hostname=hostname,
        common_name=extract_oid(subject, NameOID.COMMON_NAME),
        organization=extract_oid(subject, NameOID.ORGANIZATION_NAME),
        issuer_common_name=extract_oid(issuer, NameOID.COMMON_NAME),
        issuer_organization=extract_oid(issuer, NameOID.ORGANIZATION_NAME),
        valid_from=valid_from_utc.isoformat(),
        valid_to=valid_to_utc.isoformat(),
        days_remaining=max(0, days_remaining) if not is_expired else days_remaining,
        is_expired=is_expired,
        serial_number=str(cert.serial_number),
        signature_algorithm=sig_algo,
        subject_alternative_names=san_list
    )


def clean_hostname(url_or_host: str) -> str:
    """Normalizes inputs like https://example.com/path into example.com"""
    if "://" not in url_or_host:
        url_or_host = f"https://{url_or_host}"
    parsed = urlparse(url_or_host)
    host = parsed.hostname or url_or_host
    return host


# -----------------------------------------------------------------------------
# 3. API Endpoints / Routing Engine
# -----------------------------------------------------------------------------
@app.post("/api/v1/extract-from-url", response_model=CertificateInfoResponse)
def extract_from_url(target_url: str = Form(..., description="Domain name or full URL to query")):
    domain = clean_hostname(target_url)
    port = 443
    
    try:
        # Crucial configuration: bypass OS verification block to fetch details of broken/expired certs
        unverified_context = ssl._create_unverified_context()
        
        with socket.create_connection((domain, port), timeout=5.0) as sock:
            with unverified_context.wrap_socket(sock, server_hostname=domain) as ssock:
                # Get raw binary representation (DER format) from socket layer
                der_cert = ssock.getpeercert(binary_form=True)
                
        # Load binary directly into standard memory structures
        local_cert = x509.load_der_x509_certificate(der_cert)
        return parse_x509_certificate(local_cert, hostname=domain)

    except socket.timeout:
        raise HTTPException(status_code=504, detail=f"Network timeout connecting to host {domain}")
    except socket.gaierror:
        raise HTTPException(status_code=404, detail=f"Host resolution failed for {domain}")
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to fetch certificate handshake details: {str(e)}")


@app.post("/api/v1/decode-pem", response_model=CertificateInfoResponse)
def decode_pem(payload: PemRequest):
    try:
        # Native parsing from explicit string blocks
        pem_bytes = payload.pem_text.strip().encode("utf-8")
        local_cert = x509.load_pem_x509_certificate(pem_bytes)
        return parse_x509_certificate(local_cert)
    except ValueError as val_err:
        raise HTTPException(
            status_code=422, 
            detail=f"Invalid cryptographic structure or PEM syntax boundary errors: {str(val_err)}"
        )
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to decode PEM block payload: {str(e)}")


# -----------------------------------------------------------------------------
# 4. Interactive Console CLI Engine
# -----------------------------------------------------------------------------
class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    END = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'


def print_cert_info(info: CertificateInfoResponse):
    print(f"\n{Colors.GREEN}{Colors.BOLD}===========================================================")
    print(" 🎉 CERTIFICATE INFORMATION REPORT")
    print(f"==========================================================={Colors.END}\n")
    if info.hostname:
        print(f"  {Colors.BOLD}Domain/Hostname:{Colors.END} {Colors.CYAN}{info.hostname}{Colors.END}")
    print(f"  {Colors.BOLD}Common Name (CN):{Colors.END} {Colors.CYAN}{info.common_name or 'N/A'}{Colors.END}")
    print(f"  {Colors.BOLD}Organization (O):{Colors.END} {Colors.CYAN}{info.organization or 'N/A'}{Colors.END}")
    print(f"  {Colors.BOLD}Issuer CN:{Colors.END}        {Colors.CYAN}{info.issuer_common_name or 'N/A'}{Colors.END}")
    print(f"  {Colors.BOLD}Issuer O:{Colors.END}         {Colors.CYAN}{info.issuer_organization or 'N/A'}{Colors.END}")
    print(f"  {Colors.BOLD}Valid From:{Colors.END}       {Colors.BLUE}{info.valid_from}{Colors.END}")
    print(f"  {Colors.BOLD}Valid To:{Colors.END}         {Colors.BLUE}{info.valid_to}{Colors.END}")
    
    expiry_color = Colors.FAIL if info.is_expired else Colors.GREEN
    print(f"  {Colors.BOLD}Is Expired?:{Colors.END}      {expiry_color}{info.is_expired}{Colors.END}")
    print(f"  {Colors.BOLD}Days Remaining:{Colors.END}   {expiry_color}{info.days_remaining} days{Colors.END}")
    
    print(f"  {Colors.BOLD}Serial Number:{Colors.END}    {Colors.CYAN}{info.serial_number}{Colors.END}")
    print(f"  {Colors.BOLD}Signature Algo:{Colors.END}   {Colors.CYAN}{info.signature_algorithm}{Colors.END}")
    
    if info.subject_alternative_names:
        print(f"  {Colors.BOLD}Subject Alt Names (SANs):{Colors.END}")
        for san in info.subject_alternative_names:
            print(f"    - {Colors.CYAN}{san}{Colors.END}")
            
    print(f"\n{Colors.GREEN}{Colors.BOLD}==========================================================={Colors.END}\n")


def run_cli():
    import os
    if os.name == 'nt':
        os.system('color')  # Enable ANSI escape color codes in Windows Command Prompt

    while True:
        print(f"\n{Colors.HEADER}{Colors.BOLD}===========================================================")
        print("  🔒  SSL/TLS CERTIFICATE INFORMATION EXTRACTOR CLI  🔒  ")
        print(f"==========================================================={Colors.END}")
        print(f"Please choose an action:")
        print(f"  {Colors.GREEN}[1]{Colors.END} Extract certificate details from URL/Domain")
        print(f"  {Colors.GREEN}[2]{Colors.END} Decode pasted PEM certificate block")
        print(f"  {Colors.GREEN}[3]{Colors.END} Start FastAPI API Server")
        print(f"  {Colors.GREEN}[4]{Colors.END} Exit")
        
        try:
            choice = input(f"\n{Colors.CYAN}{Colors.BOLD}Select an option [1-4]:{Colors.END} ").strip()
        except (KeyboardInterrupt, EOFError):
            print(f"\n{Colors.WARNING}Exiting CLI...{Colors.END}\n")
            break
            
        if choice == "1":
            try:
                target = input(f"\nEnter domain or full URL (e.g. google.com):\n> ").strip()
            except (KeyboardInterrupt, EOFError):
                continue
            if not target:
                print(f"{Colors.FAIL}Error: Input cannot be empty.{Colors.END}")
                continue
            
            domain = clean_hostname(target)
            print(f"\nFetching certificate handshake from {Colors.CYAN}{domain}{Colors.END}...")
            try:
                unverified_context = ssl._create_unverified_context()
                with socket.create_connection((domain, 443), timeout=5.0) as sock:
                    with unverified_context.wrap_socket(sock, server_hostname=domain) as ssock:
                        der_cert = ssock.getpeercert(binary_form=True)
                
                cert = x509.load_der_x509_certificate(der_cert)
                info = parse_x509_certificate(cert, hostname=domain)
                print_cert_info(info)
            except socket.timeout:
                print(f"{Colors.FAIL}Error: Network timeout connecting to host {domain}{Colors.END}")
            except socket.gaierror:
                print(f"{Colors.FAIL}Error: Host resolution failed for {domain}{Colors.END}")
            except Exception as e:
                print(f"{Colors.FAIL}Error fetching certificate: {e}{Colors.END}")
                
        elif choice == "2":
            print(f"\nPaste your PEM certificate block below.")
            print(f"When finished, press {Colors.BOLD}Ctrl+Z then Enter{Colors.END} (Windows) or {Colors.BOLD}Ctrl+D{Colors.END} (Linux/macOS) to submit:\n")
            
            lines = []
            while True:
                try:
                    line = input()
                    lines.append(line)
                except EOFError:
                    break
                except KeyboardInterrupt:
                    lines = []
                    print(f"\n{Colors.WARNING}Paste cancelled.{Colors.END}")
                    break
            
            pem_text = "\n".join(lines).strip()
            if not pem_text:
                print(f"{Colors.FAIL}Error: PEM block is empty.{Colors.END}")
                continue
            
            print(f"\nDecoding certificate...")
            try:
                cert = x509.load_pem_x509_certificate(pem_text.encode("utf-8"))
                info = parse_x509_certificate(cert)
                print_cert_info(info)
            except Exception as e:
                print(f"{Colors.FAIL}Error decoding PEM: {e}{Colors.END}")
                
        elif choice == "3":
            print(f"\nStarting FastAPI server on http://localhost:8000 ...")
            import uvicorn
            uvicorn.run(app, host="0.0.0.0", port=8000)
            break
            
        elif choice == "4":
            print(f"\nGoodbye!")
            break
        else:
            print(f"{Colors.FAIL}Invalid option. Please choose 1, 2, 3, or 4.{Colors.END}")


if __name__ == "__main__":
    import sys
    # If a command-line arg is passed (like --server) or stdin is not a tty, run the server.
    # Otherwise, open the interactive console menu.
    if "--server" in sys.argv or not sys.stdin.isatty():
        import uvicorn
        uvicorn.run(app, host="0.0.0.0", port=8000)
    else:
        run_cli()
