from django.urls import path
from . import views
from .views import RegisterView, home, index, logout_view, profile

urlpatterns = [
    path('', home, name='users-home'),
    path('register/', RegisterView.as_view(), name='users-register'),
    path('profile/', profile, name='users-profile'),
    path('logout_view/', logout_view, name='logout_view'),
    path('index/', index, name='users-index'),
    path('Basic_report/', views.Basic_report, name='Basic_report'),
    path('Metrics_report/', views.Metrics_report, name='Metrics_report'),
    path('Deploy_8/', views.Deploy_8, name='Deploy_8'),
    path('profile_list/', views.profile_list, name='profile_list'),
    path('get_random_iiot_data/', views.get_random_iiot_data, name='get_random_iiot_data'),
    path('Air_db', views.Air_db, name='Air_db'),
]
