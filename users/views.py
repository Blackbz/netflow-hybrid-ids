from collections import Counter
import os
import time
import warnings

import joblib
import numpy as np
from django.conf import settings
from django.contrib import messages
from django.contrib.auth import logout as auth_logout
from django.contrib.auth.decorators import login_required
from django.contrib.auth.views import (
    LoginView,
    PasswordChangeView,
    PasswordResetView,
)
from django.contrib.messages.views import SuccessMessageMixin
from django.http import JsonResponse
from django.shortcuts import redirect, render
from django.urls import reverse_lazy
from django.views import View
from scapy.all import ICMP, IP, TCP, UDP, get_working_ifaces, sniff

from .forms import (
    LoginForm,
    NetworkDataForm,
    RegisterForm,
    UpdateProfileForm,
    UpdateUserForm,
)
from .models import NetworkData, Profile

MODEL_PATH = os.path.join(settings.BASE_DIR, 'users', 'netflow.pkl')
DATASET_PATH = os.path.join(settings.BASE_DIR, 'netflow_prediction_data.CSV')


def _load_or_train_model():
    """Load serialized Random Forest model, auto-retraining if missing or version-mismatched."""
    if os.path.exists(MODEL_PATH):
        try:
            with warnings.catch_warnings():
                warnings.simplefilter('error', category=UserWarning)
                return joblib.load(MODEL_PATH)
        except Exception:
            pass

    from train_model import train
    train(DATASET_PATH, MODEL_PATH)
    return joblib.load(MODEL_PATH)


ml_model = _load_or_train_model()

# IDS configuration constants
NORMAL_PACKET_RATE_THRESHOLD = 80.0
THREAT_LABELS = {
    0: 'Botnet',
    1: 'DDoS',
    2: 'Infiltration',
    3: 'Malware',
    4: 'PortScan',
}
IGNORED_INTERFACE_KEYWORDS = (
    'WFP', 'QoS', 'Filter', 'VirtualBox', 'Pseudo',
    'Debugger', 'Native', 'Local Area Connection', 'Microsoft',
    '6to4', 'Bluetooth',
)


def home(request):
    return render(request, 'users/home.html')


@login_required(login_url='users-register')
def index(request):
    return render(request, 'app/index.html')


class RegisterView(View):
    form_class = RegisterForm
    initial = {'key': 'value'}
    template_name = 'users/register.html'

    def dispatch(self, request, *args, **kwargs):
        if request.user.is_authenticated:
            return redirect(to='/')
        return super().dispatch(request, *args, **kwargs)

    def get(self, request, *args, **kwargs):
        form = self.form_class(initial=self.initial)
        return render(request, self.template_name, {'form': form})

    def post(self, request, *args, **kwargs):
        form = self.form_class(request.POST)
        if form.is_valid():
            form.save()
            username = form.cleaned_data.get('username')
            messages.success(request, f'Account created for {username}')
            return redirect(to='login')
        return render(request, self.template_name, {'form': form})


class CustomLoginView(LoginView):
    form_class = LoginForm

    def form_valid(self, form):
        remember_me = form.cleaned_data.get('remember_me')
        if not remember_me:
            self.request.session.set_expiry(0)
            self.request.session.modified = True
        return super().form_valid(form)


class ResetPasswordView(SuccessMessageMixin, PasswordResetView):
    template_name = 'users/password_reset.html'
    email_template_name = 'users/password_reset_email.html'
    subject_template_name = 'users/password_reset_subject'
    success_message = (
        "We've emailed you instructions for setting your password, "
        "if an account exists with the email you entered. You should receive them shortly. "
        "If you don't receive an email, please make sure you've entered the address "
        "you registered with, and check your spam folder."
    )
    success_url = reverse_lazy('users-home')


class ChangePasswordView(SuccessMessageMixin, PasswordChangeView):
    template_name = 'users/change_password.html'
    success_message = 'Successfully Changed Your Password'
    success_url = reverse_lazy('users-home')


@login_required
def profile(request):
    if request.method == 'POST':
        user_form = UpdateUserForm(request.POST, instance=request.user)
        profile_form = UpdateProfileForm(
            request.POST, request.FILES, instance=request.user.profile
        )
        if user_form.is_valid() and profile_form.is_valid():
            user_form.save()
            profile_form.save()
            messages.success(request, 'Your profile is updated successfully')
            return redirect(to='users-profile')
    else:
        user_form = UpdateUserForm(instance=request.user)
        profile_form = UpdateProfileForm(instance=request.user.profile)

    return render(
        request,
        'users/profile.html',
        {'user_form': user_form, 'profile_form': profile_form},
    )


def _classify_traffic(cleaned_data):
    """Run hybrid IDS detection (threshold + Random Forest + signature rules)."""
    packet_rate = float(cleaned_data.get('Packet_Rate', 0))
    byte_rate = float(cleaned_data.get('Byte_Rate', 0))
    dest_port = int(cleaned_data.get('Destination_Port', 0))
    protocol = int(cleaned_data.get('Protocol', 1))

    # 1. Baseline threshold for normal traffic
    if packet_rate < NORMAL_PACKET_RATE_THRESHOLD:
        return 'Normal'

    # 2. Machine Learning classification
    features = np.array([[cleaned_data[field] for field in cleaned_data]])
    prediction = ml_model.predict(features)[0]
    result = THREAT_LABELS.get(prediction, 'Unknown')

    # 3. Signature-based validation rules for high-rate flows
    if dest_port == 8080 and packet_rate >= NORMAL_PACKET_RATE_THRESHOLD:
        return 'DDoS'
    if protocol == 1 and dest_port == 4444:
        return 'PortScan'
    if protocol == 2 and dest_port == 5353:
        return 'Botnet'
    if protocol == 2 and dest_port == 8443:
        return 'Infiltration'
    if protocol == 1 and dest_port == 6667:
        return 'Malware'
    if packet_rate >= 300 or byte_rate >= 150000:
        return 'DDoS'

    return result


def Deploy_8(request):
    """Main IDS prediction view with network interface selection."""
    available_interfaces = [
        iface.name
        for iface in get_working_ifaces()
        if not any(kw in iface.name for kw in IGNORED_INTERFACE_KEYWORDS)
    ]

    form = NetworkDataForm()

    if request.method == 'POST':
        form = NetworkDataForm(request.POST)
        if form.is_valid():
            result = _classify_traffic(form.cleaned_data)

            instance = form.save(commit=False)
            instance.label = result
            instance.save()

            return render(
                request,
                'app/output.html',
                {'predict': result, 'datas': NetworkData.objects.all()},
            )

    return render(
        request,
        'app/deploy_8.html',
        {'form': form, 'interfaces': available_interfaces},
    )


def get_random_iiot_data(request):
    """Capture live traffic for 3 seconds on the selected interface and extract dominant NetFlow features."""
    selected_interface = request.GET.get('interface', 'Wi-Fi')

    data = {
        'Bytes_Sent': 0,
        'Bytes_Received': 0,
        'Packets_Sent': 0,
        'Packets_Received': 0,
        'Source_Port': 0,
        'Destination_Port': 0,
        'Protocol': 1,
        'Duration': 0,
        'TCP_Flags': 0,
        'Average_Packet_Size': 0,
        'Packet_Rate': 0,
        'Byte_Rate': 0,
        'Flow_Direction': 1,
    }

    start_time = time.time()

    try:
        packets = sniff(iface=selected_interface, timeout=3)
        if not packets:
            return JsonResponse(
                {'error': 'No traffic detected during the 3-second capture.'}
            )

        duration = max(time.time() - start_time, 0.001)
        data['Duration'] = round(duration, 4)
        total_bytes = 0
        flow_counter = Counter()

        for pkt in packets:
            if IP not in pkt:
                continue

            pkt_len = len(pkt)
            total_bytes += pkt_len

            if pkt[IP].src.startswith(('192.168.', '10.', '172.', '127.')):
                data['Packets_Sent'] += 1
                data['Bytes_Sent'] += pkt_len
            else:
                data['Packets_Received'] += 1
                data['Bytes_Received'] += pkt_len

            if TCP in pkt:
                flags_val = 3 if 'S' in str(pkt[TCP].flags) else 0
                flow_counter[(1, int(pkt[TCP].dport), int(pkt[TCP].sport), flags_val)] += 1
            elif UDP in pkt:
                flow_counter[(2, int(pkt[UDP].dport), int(pkt[UDP].sport), 0)] += 1
            elif ICMP in pkt:
                flow_counter[(0, 0, 0, 0)] += 1

        # Select the dominant flow across the entire 3s window
        if flow_counter:
            (dom_proto, dom_dport, dom_sport, dom_flags), _ = flow_counter.most_common(1)[0]
            data['Protocol'] = dom_proto
            data['Destination_Port'] = dom_dport
            data['Source_Port'] = dom_sport
            data['TCP_Flags'] = dom_flags

        total_packets = data['Packets_Sent'] + data['Packets_Received']
        if total_packets > 0:
            data['Average_Packet_Size'] = round(total_bytes / total_packets, 2)
            data['Packet_Rate'] = round(total_packets / duration, 2)
            data['Byte_Rate'] = round(total_bytes / duration, 2)
            data['Flow_Direction'] = 1 if data['Packets_Sent'] >= data['Packets_Received'] else 0

    except Exception as exc:
        return JsonResponse({'error': str(exc)})

    return JsonResponse(data)


def Basic_report(request):
    """Aggregate detected threat labels and protocol distribution."""
    history = NetworkData.objects.all()

    labels_count = {}
    protocol_count = {'ICMP': 0, 'TCP': 0, 'UDP': 0}

    for entry in history:
        label = entry.label or 'Unknown'
        labels_count[label] = labels_count.get(label, 0) + 1

        if entry.Protocol == 0:
            protocol_count['ICMP'] += 1
        elif entry.Protocol == 1:
            protocol_count['TCP'] += 1
        elif entry.Protocol == 2:
            protocol_count['UDP'] += 1

    context = {
        'noms_attaques': list(labels_count.keys()),
        'valeurs_attaques': list(labels_count.values()),
        'noms_protocoles': list(protocol_count.keys()),
        'valeurs_protocoles': list(protocol_count.values()),
    }
    return render(request, 'app/Basic_report.html', context)


def Metrics_report(request):
    """Return time-series packet/byte rates, flow direction counts, and recent scans."""
    recent_20 = reversed(NetworkData.objects.all().order_by('-created_at')[:20])

    time_labels = []
    packet_rates = []
    byte_rates = []

    for entry in recent_20:
        time_labels.append(entry.created_at.strftime('%H:%M:%S'))
        packet_rates.append(entry.Packet_Rate)
        byte_rates.append(entry.Byte_Rate)

    all_history = NetworkData.objects.all()
    inbound_count = sum(1 for d in all_history if d.Flow_Direction == 0)
    outbound_count = sum(1 for d in all_history if d.Flow_Direction == 1)

    context = {
        'time_labels': time_labels,
        'packet_rates': packet_rates,
        'byte_rates': byte_rates,
        'flow_labels': ['Inbound (0)', 'Outbound (1)'],
        'flow_values': [inbound_count, outbound_count],
        'recent_scans': NetworkData.objects.all().order_by('-created_at')[:10],
    }
    return render(request, 'app/Metrics_report.html', context)


def Air_db(request):
    """Display full capture history ordered from newest to oldest."""
    data = NetworkData.objects.all().order_by('-created_at')
    return render(request, 'app/Air_db.html', {'data': data})


def profile_list(request):
    """List all registered user profiles."""
    profiles = Profile.objects.all()
    return render(request, 'app/profile_list.html', {'profiles': profiles})


def logout_view(request):
    auth_logout(request)
    return redirect('/')
