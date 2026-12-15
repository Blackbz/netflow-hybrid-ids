import os

from django.contrib.auth.models import User
from django.db import models
from PIL import Image


class Profile(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE)
    avatar = models.ImageField(default='default.jpg', upload_to='profile_images')
    bio = models.TextField()

    def __str__(self):
        return self.user.username

    def save(self, *args, **kwargs):
        super().save(*args, **kwargs)
        if self.avatar and os.path.exists(self.avatar.path):
            img = Image.open(self.avatar.path)
            if img.height > 100 or img.width > 100:
                img.thumbnail((100, 100))
                img.save(self.avatar.path)


class NetworkData(models.Model):
    Source_Port = models.IntegerField()
    Destination_Port = models.IntegerField()
    Protocol = models.FloatField()
    Duration = models.FloatField()
    Bytes_Sent = models.FloatField()
    Bytes_Received = models.FloatField()
    Packets_Sent = models.FloatField()
    Packets_Received = models.FloatField()
    Flow_Direction = models.FloatField()
    TCP_Flags = models.IntegerField()
    Average_Packet_Size = models.FloatField()
    Packet_Rate = models.FloatField()
    Byte_Rate = models.FloatField()
    label = models.CharField(max_length=200)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"Network Data - {self.label} @ {self.created_at.strftime('%Y-%m-%d %H:%M:%S')}"
